import streamlit as st
import pandas as pd
import joblib
import json
import os
import plotly.express as px
from fpdf import FPDF
from datetime import datetime, time, timedelta
import numpy as np
import xml.etree.ElementTree as ET
import io

# --- 1. KONFIGURASI HALAMAN ---
st.set_page_config(
    page_title="A.R.Y.A | SOC Analytics Platform", 
    layout="wide", 
    page_icon="🛡️",
    initial_sidebar_state="collapsed"
)

# --- KAMUS BAHASA (TRANSLATIONS) ---
translations = {
    "id": {
        # Dashboard UI
        "page_title": "🛡️ A.R.Y.A. | Platform Analitik SOC",
        "page_subtitle": "**Advanced Reconnaissance & Yield Analyzer** - Dashboard Threat Hunting Komprehensif",
        "lang_label": "Bahasa / Language:",
        "data_config_expander": "📂 Sumber Data & Konfigurasi",
        "source_label": "Sumber Data:", # <--- Kunci yang menyebabkan error sebelumnya
        "source_sim": "Simulator Lokal",
        "source_upload": "Upload Log (JSON/TXT/MD/CSV/XML)",
        "upload_label": "Upload File Log (Bisa Banyak File)",
        "btn_analyze": "🚀 Analisa Log",
        "success_load": "Data Dimuat: {count} event berhasil diproses dari {files} file.",
        "error_nodata": "Tidak ada data ditemukan atau format tidak valid.",
        "asset_info_title": "### 🖥️ Informasi Aset (Agent View)",
        "agent_name": "Nama Agent",
        "agent_ip": "IP Address",
        "agent_id": "Agent ID",
        "agent_status": "Status",
        "warn_no_agent": "Tidak ada informasi agent ditemukan dalam log.",
        "kpi_title": "📊 Ringkasan Eksekutif (Global)",
        "kpi_total": "Total Event Keamanan",
        "kpi_critical": "Ancaman Kritis (Lvl 10+)",
        "kpi_integrity": "Perubahan Integritas (FIM)",
        "kpi_auth": "Kegagalan Autentikasi",
        "delta_analyzed": "Dianalisis",
        "delta_action": "Perlu Tindakan",
        "delta_safe": "Aman",
        "chart_evolution": "#### 📈 Evolusi Alert Seiring Waktu",
        "chart_top_rules": "#### 🛡️ 5 Rule Alert Teratas",
        "detail_title": "### 📋 Laporan Detail Teknis",
        "tab_summary": "Ringkasan Alert",
        "tab_ip": "Top Source IP",
        "tab_raw": "Data Mentah",
        "info_no_src_ip": "Tidak ada data Source IP yang tersedia.",
        "report_title": "🖨️ Ekspor Laporan Profesional",
        "input_shift": "ID Shift",
        "input_date": "Tanggal Laporan",
        "input_start": "Waktu Mulai",
        "input_end": "Waktu Selesai",
        "btn_download": "⬇️ Download Laporan",
        "btn_generate": "⚙️ Buat Laporan PDF",
        "btn_new": "🔄 Buat Baru",
        "footer_disclaimer": "Gratis untuk kalangan terbatas. Gunakan aplikasi ini dengan tanggung jawab penuh.",
        
        # PDF Report Content
        "pdf_header_title": "Laporan Threat Hunting | Operasi SOC",
        "pdf_footer_text": "Halaman {page} | Dibuat oleh A.R.Y.A Intelligence",
        "pdf_agent_section": "Laporan Analisis Agent: {agent_name}",
        "pdf_sec1": "1. Informasi Aset & Lingkup",
        "pdf_agent_name": "Nama Agent",
        "pdf_ip_addr": "Alamat IP",
        "pdf_agent_id": "Agent ID",
        "pdf_period": "Periode Laporan",
        "pdf_team": "Tim Operasional", 
        "pdf_sec2": "2. Ringkasan Eksekutif",
        "pdf_summary_text": "Untuk agent ini, selama periode {start} hingga {end}, sistem mendeteksi total {total} event keamanan. Di antaranya, {crit} event diklasifikasikan sebagai KRITIS (Level 10+).\n\nAlert yang paling sering terdeteksi adalah '{top}'.",
        "pdf_sec3": "3. Laporan Teknis: Detail Alert Teratas",
        "pdf_tbl_rule_id": "ID Rule",
        "pdf_tbl_desc": "Deskripsi",
        "pdf_tbl_level": "Level",
        "pdf_tbl_count": "Jumlah",
        "pdf_sec4": "4. IP Sumber Teratas (Top Attackers)",
        "pdf_tbl_src_ip": "Alamat IP Sumber",
        "pdf_tbl_total": "Total Event",
        "pdf_sec5": "5. Pemantauan Integritas File (FIM)",
        "pdf_tbl_time": "Waktu",
        "pdf_tbl_path": "Lokasi File",
        "pdf_tbl_action": "Aksi",
        "pdf_sec6": "6. Rekomendasi & Solusi",
        "pdf_rec_intro": "Berdasarkan analisis alert spesifik untuk agent ini, rekomendasi berikut diajukan:",
        "pdf_crit_title": "TINDAKAN ALERT KRITIS DIPERLUKAN",
        "pdf_crit_desc": "Terdapat {count} alert dengan Level 10 atau lebih tinggi pada agent ini. Segera isolasi dan investigasi.",
        "pdf_ssh_title": "Keamanan SSH/Autentikasi",
        "pdf_ssh_desc": "- Terapkan kebijakan password kuat dan Multi-Factor Authentication (MFA) pada server ini.\n- Periksa log auth.log untuk IP mencurigakan.",
        "pdf_fim_title": "Pemantauan Integritas File",
        "pdf_fim_desc": "- Verifikasi integritas file sistem yang berubah. Jika tidak sah, kembalikan dari backup bersih.",
        "pdf_gen_title": "Praktik Terbaik Umum",
        "pdf_gen_desc": "- Pastikan agent Wazuh selalu aktif dan terhubung.\n- Tinjau policy firewall lokal pada host ini."
    },
    "en": {
        # Dashboard UI
        "page_title": "🛡️ A.R.Y.A. | SOC Analytics Platform",
        "page_subtitle": "**Advanced Reconnaissance & Yield Analyzer** - Comprehensive Threat Hunting Dashboard",
        "lang_label": "Select Language:",
        "data_config_expander": "📂 Data Source & Configuration",
        "source_label": "Data Source:", # <--- Pastikan kunci ini ada
        "source_sim": "Local Simulator",
        "source_upload": "Upload Log (JSON/TXT/MD/CSV/XML)",
        "upload_label": "Upload Log File (Multiple Files Allowed)",
        "btn_analyze": "🚀 Analyze Logs",
        "success_load": "Data Loaded: {count} events processed from {files} files.",
        "error_nodata": "No valid data found or format not supported.",
        "asset_info_title": "### 🖥️ Asset Information (Agent View)",
        "agent_name": "Agent Name",
        "agent_ip": "IP Address",
        "agent_id": "Agent ID",
        "agent_status": "Status",
        "warn_no_agent": "No agent information found in logs.",
        "kpi_title": "📊 Executive Summary (Global)",
        "kpi_total": "Total Security Events",
        "kpi_critical": "Critical Threats (Lvl 10+)",
        "kpi_integrity": "Integrity Changes (FIM)",
        "kpi_auth": "Authentication Failures",
        "delta_analyzed": "Analyzed",
        "delta_action": "Action Needed",
        "delta_safe": "Safe",
        "chart_evolution": "#### 📈 Alerts Evolution Over Time",
        "chart_top_rules": "#### 🛡️ Top 5 Alert Rules",
        "detail_title": "### 📋 Technical Detail Report",
        "tab_summary": "Alerts Summary",
        "tab_ip": "Top Source IPs",
        "tab_raw": "Raw Data View",
        "info_no_src_ip": "No Source IP data available.",
        "report_title": "🖨️ Export Professional Report",
        "input_shift": "Shift ID",
        "input_date": "Report Date",
        "input_start": "Start Time",
        "input_end": "End Time",
        "btn_download": "⬇️ Download PDF Report",
        "btn_generate": "⚙️ Generate PDF Report",
        "btn_new": "🔄 Generate New",
        "footer_disclaimer": "Free for limited use. Use this application responsibly.",
        
        # PDF Report Content
        "pdf_header_title": "Threat Hunting Report | SOC Operations",
        "pdf_footer_text": "Page {page} | Generated by A.R.Y.A Intelligence",
        "pdf_agent_section": "Agent Analysis Report: {agent_name}",
        "pdf_sec1": "1. Asset & Scope Information",
        "pdf_agent_name": "Agent Name",
        "pdf_ip_addr": "IP Address",
        "pdf_agent_id": "Agent ID",
        "pdf_period": "Report Period",
        "pdf_team": "Operational Team",
        "pdf_sec2": "2. Executive Summary",
        "pdf_summary_text": "For this agent, during the period {start} to {end}, the system detected {total} security events. Among these, {crit} events were classified as CRITICAL (Level 10+).\n\nThe most frequent alert detected was '{top}'.",
        "pdf_sec3": "3. Technical Report: Top Alerts Details",
        "pdf_tbl_rule_id": "Rule ID",
        "pdf_tbl_desc": "Description",
        "pdf_tbl_level": "Level",
        "pdf_tbl_count": "Count",
        "pdf_sec4": "4. Top Source IPs (Attackers)",
        "pdf_tbl_src_ip": "Source IP Address",
        "pdf_tbl_total": "Total Events",
        "pdf_sec5": "5. File Integrity Monitoring (FIM)",
        "pdf_tbl_time": "Time",
        "pdf_tbl_path": "File Path",
        "pdf_tbl_action": "Action",
        "pdf_sec6": "6. Recommendations & Solutions",
        "pdf_rec_intro": "Based on the specific alerts for this agent, the following recommendations are proposed:",
        "pdf_crit_title": "CRITICAL ALERT ACTION REQUIRED",
        "pdf_crit_desc": "There are {count} alerts with Level 10 or higher on this agent. Isolate and investigate immediately.",
        "pdf_ssh_title": "SSH/Authentication Security",
        "pdf_ssh_desc": "- Enforce strong password policies and MFA on this server.\n- Check auth.log for suspicious IPs.",
        "pdf_fim_title": "File Integrity Monitoring",
        "pdf_fim_desc": "- Verify file changes listed in the FIM section. If unauthorized, restore from clean backup.",
        "pdf_gen_title": "General Best Practices",
        "pdf_gen_desc": "- Ensure Wazuh agent is active and connected.\n- Review local firewall policies."
    }
}

# --- TOP BAR (LANGUAGE SELECTOR) ---
col_lang1, col_lang2 = st.columns([5, 1])

with col_lang2:
    lang_choice = st.selectbox("🌐 Bahasa/Language", ["Indonesia", "English"], label_visibility="collapsed")
    lang_code = "id" if lang_choice == "Indonesia" else "en"
    t = translations[lang_code] 

# --- HARDCODED DARK THEME ---
bg_color = "#0E1117"
text_color = "#FAFAFA"
card_bg = "#262730"
metric_val_color = "#4DA6FF"
footer_bg = "#0E1117"
footer_text = "#FAFAFA"
border_color = "#333333"
chart_theme = "plotly_dark"
header_color = "#4DA6FF"

st.markdown(f"""
<style>
    [data-testid="stMetricValue"] {{ 
        font-size: 24px; 
        font-weight: bold; 
        color: {metric_val_color}; 
    }}
    .report-container {{ 
        border: 1px solid {border_color}; 
        padding: 20px; 
        border-radius: 10px; 
        background-color: {card_bg}; 
        margin-bottom: 20px; 
    }}
    h1 {{ color: {header_color}; }}
    h2, h3 {{ color: {text_color}; }}
    
    /* Custom Tables */
    .dataframe {{ font-size: 12px !important; }}
    
    /* Footer */
    .footer {{
        position: fixed;
        left: 0;
        bottom: 0;
        width: 100%;
        background-color: {footer_bg};
        color: {footer_text};
        text-align: center;
        padding: 10px 0;
        font-size: 12px;
        border-top: 1px solid {border_color};
        z-index: 1000;
    }}
    .block-container {{ padding-bottom: 80px; }}
</style>
""", unsafe_allow_html=True)

# --- 2. LOAD MODEL AI ---
try:
    model = joblib.load('models/isolation_forest.pkl')
    encoder = joblib.load('models/protocol_encoder.pkl')
except FileNotFoundError:
    model = None
    encoder = None

# --- 3. CLASS WAZUH REPORT GENERATOR ---
class WazuhPDF(FPDF):
    def __init__(self, header_title, footer_text):
        super().__init__()
        self.header_title = header_title
        self.footer_text = footer_text

    def header(self):
        self.set_font('Arial', 'B', 12)
        self.set_text_color(100, 100, 100)
        self.cell(0, 10, self.header_title, 0, 0, 'R')
        self.ln(15)

    def footer(self):
        self.set_y(-15)
        self.set_font('Arial', 'I', 8)
        self.set_text_color(150, 150, 150)
        page_text = self.footer_text.replace("{page}", str(self.page_no()))
        self.cell(0, 10, page_text, 0, 0, 'C')

    def section_title(self, label):
        self.set_font('Arial', 'B', 14)
        self.set_text_color(0, 90, 158)
        self.cell(0, 10, label, 0, 1, 'L')
        self.set_draw_color(200, 200, 200)
        self.line(10, self.get_y(), 200, self.get_y())
        self.ln(5)

    def info_box(self, label, value):
        self.set_font('Arial', 'B', 10)
        self.set_text_color(0, 0, 0)
        self.cell(45, 8, label, 0, 0)
        self.set_font('Arial', '', 10)
        self.cell(0, 8, f": {value}", 0, 1)

    def custom_table(self, header, data, col_widths):
        self.set_font('Arial', 'B', 8)
        self.set_fill_color(230, 240, 250)
        self.set_text_color(0, 0, 0)
        for i, h in enumerate(header):
            self.cell(col_widths[i], 8, h, 1, 0, 'C', 1)
        self.ln()
        
        self.set_font('Arial', '', 7)
        self.set_text_color(50, 50, 50)
        fill = False
        for row in data:
            if self.get_y() > 270:
                self.add_page()
                self.set_font('Arial', 'B', 8)
                self.set_fill_color(230, 240, 250)
                for i, h in enumerate(header):
                    self.cell(col_widths[i], 8, h, 1, 0, 'C', 1)
                self.ln()
                self.set_font('Arial', '', 7)

            self.set_fill_color(245, 245, 245) if fill else self.set_fill_color(255, 255, 255)
            
            for i, txt in enumerate(row):
                text_str = str(txt)
                if len(text_str) > 35: text_str = text_str[:32] + "..."
                self.cell(col_widths[i], 7, text_str, 1, 0, 'L', fill)
            
            self.ln()
            fill = not fill
            
    def add_paragraph(self, title, text):
        self.set_font('Arial', 'B', 11)
        self.set_text_color(0, 0, 0)
        self.cell(0, 8, title, 0, 1, 'L')
        self.set_font('Arial', '', 10)
        self.set_text_color(50, 50, 50)
        self.multi_cell(0, 6, text)
        self.ln(5)

def generate_wazuh_report(full_df, unique_agents, start_str, end_str, shift_id, trans):
    # Inisialisasi PDF satu kali untuk semua agent
    pdf = WazuhPDF(trans["pdf_header_title"], trans["pdf_footer_text"])

    if unique_agents.empty:
        pdf.add_page()
        pdf.section_title("No Agent Data Available for Report")
        return pdf.output(dest='S').encode('latin-1')

    # --- LOOPING UNTUK SETIAP AGENT ---
    for idx, agent_row in unique_agents.iterrows():
        agent_name = agent_row['agent_name']
        agent_id = agent_row['agent_id']
        agent_ip = agent_row['agent_ip']
        
        # Filter data KHUSUS untuk agent ini
        df_agent = full_df[full_df['agent_name'] == agent_name]
        
        # Jika tidak ada log untuk agent ini di periode ini, skip
        if df_agent.empty:
            continue

        pdf.add_page()
        
        # Judul Besar per Agent
        pdf.set_font('Arial', 'B', 16)
        pdf.set_text_color(0, 90, 158)
        title_text = trans["pdf_agent_section"].format(agent_name=agent_name)
        pdf.cell(0, 10, title_text, 0, 1, 'C')
        pdf.ln(5)

        # --- BAGIAN 1: INFO ASET ---
        pdf.section_title(trans["pdf_sec1"])
        pdf.set_fill_color(240, 240, 240)
        pdf.rect(10, pdf.get_y(), 190, 35, 'F') # Adjusted height for extra line
        pdf.set_y(pdf.get_y() + 2)
        
        pdf.info_box(trans["pdf_agent_name"], agent_name)
        pdf.info_box(trans["pdf_ip_addr"], agent_ip)
        pdf.info_box(trans["pdf_agent_id"], agent_id)
        pdf.info_box(trans["pdf_period"], f"{start_str} to {end_str}")
        # Shift ID Format Baru: "Tim Operasional : Shift X"
        pdf.info_box(trans["pdf_team"], f"Shift {shift_id}") 
        pdf.ln(10)

        # --- BAGIAN 2: RINGKASAN EKSEKUTIF ---
        pdf.section_title(trans["pdf_sec2"])
        total_alerts = len(df_agent)
        critical_alerts = len(df_agent[df_agent['rule_level'] >= 10])
        
        if not df_agent.empty:
            top_rule = df_agent['rule_desc'].mode()[0]
        else:
            top_rule = "None"
        
        summary_text = trans["pdf_summary_text"].format(
            start=start_str,
            end=end_str,
            total=total_alerts,
            crit=critical_alerts,
            top=top_rule
        )
        pdf.set_font('Arial', '', 10)
        pdf.multi_cell(0, 6, summary_text)
        pdf.ln(10)

        # --- BAGIAN 3: DETAIL TEKNIS ---
        pdf.section_title(trans["pdf_sec3"])
        
        top_alerts = df_agent.groupby(['rule_id', 'rule_desc']).agg(
            Level=('rule_level', 'max'),
            Count=('rule_desc', 'count')
        ).reset_index().sort_values('Count', ascending=False).head(10)
        
        table_data = []
        for _, row in top_alerts.iterrows():
            table_data.append([
                str(row['rule_id']), 
                str(row['rule_desc']), 
                str(row['Level']), 
                str(row['Count'])
            ])
        
        header = [trans["pdf_tbl_rule_id"], trans["pdf_tbl_desc"], trans["pdf_tbl_level"], trans["pdf_tbl_count"]]
        widths = [25, 105, 20, 40]
        pdf.custom_table(header, table_data, widths)
        pdf.ln(10)

        # --- BAGIAN 4: TOP SOURCE IP ---
        pdf.section_title(trans["pdf_sec4"])
        if 'src_ip' in df_agent.columns:
            src_data = df_agent[df_agent['src_ip'] != 'N/A']
            top_ips = src_data['src_ip'].value_counts().head(10).reset_index()
            top_ips.columns = ['Source IP', 'Count']
            
            ip_data = []
            for _, row in top_ips.iterrows():
                ip_data.append([str(row['Source IP']), str(row['Count'])])
            
            pdf.custom_table([trans["pdf_tbl_src_ip"], trans["pdf_tbl_total"]], ip_data, [120, 70])
        else:
            pdf.multi_cell(0, 6, "No Source IP data available.")
        pdf.ln(10)

        # --- BAGIAN 5: FIM ---
        fim_events = df_agent[df_agent['event_type'] == 'integrity']
        if not fim_events.empty:
            pdf.section_title(trans["pdf_sec5"])
            fim_data = []
            for _, row in fim_events.head(10).iterrows():
                fim_data.append([
                    str(row['timestamp'])[11:19],
                    str(row['filepath']),
                    str(row['rule_desc'])
                ])
            pdf.custom_table([trans["pdf_tbl_time"], trans["pdf_tbl_path"], trans["pdf_tbl_action"]], fim_data, [30, 90, 70])
            pdf.ln(10)

        # --- BAGIAN 6: REKOMENDASI ---
        pdf.section_title(trans["pdf_sec6"])
        
        pdf.set_font('Arial', '', 10)
        pdf.multi_cell(0, 6, trans["pdf_rec_intro"])
        pdf.ln(5)

        if critical_alerts > 0:
            pdf.add_paragraph(trans["pdf_crit_title"], 
                            trans["pdf_crit_desc"].format(count=critical_alerts))

        if any('ssh' in str(desc).lower() for desc in df_agent['rule_desc'].unique()):
            pdf.add_paragraph(trans["pdf_ssh_title"], trans["pdf_ssh_desc"])

        if any('integrity' in str(type).lower() for type in df_agent['event_type'].unique()):
            pdf.add_paragraph(trans["pdf_fim_title"], trans["pdf_fim_desc"])

        pdf.add_paragraph(trans["pdf_gen_title"], trans["pdf_gen_desc"])

    return pdf.output(dest='S').encode('latin-1')

# --- 4. PARSER DATA ---
def parse_data(source_type, file_objs=None):
    data = []
    
    def process_log_line(line, source_filename="unknown"):
        try:
            log = json.loads(line)
            
            ts = log.get('timestamp', datetime.now())
            rule = log.get('rule', {})
            rule_level = int(rule.get('level', 0))
            rule_id = rule.get('id', '0000')
            rule_desc = rule.get('description', 'Unknown Event')
            
            agent = log.get('agent', {})
            agent_name = agent.get('name', 'unknown-agent')
            agent_id = agent.get('id', 'N/A')
            agent_ip = agent.get('ip', 'N/A')
            
            data_field = log.get('data', {})
            src_ip = data_field.get('srcip', 'N/A')
            src_port = data_field.get('srcport', 0)
            dst_ip = data_field.get('dstip', 'N/A')
            dst_port = data_field.get('dstport', 0)
            username = data_field.get('dstuser', data_field.get('srcuser', 'N/A'))
            protocol = data_field.get('protocol', 'TCP')
            
            event_type = "alert"
            filepath = "N/A"
            
            if 'syscheck' in log:
                event_type = "integrity"
                filepath = log.get('syscheck', {}).get('path', 'N/A')
            
            packet_size = data_field.get('packet_size', 0)
            
            return {
                'source_file': source_filename, # Track asal file
                'timestamp': ts,
                'event_type': event_type,
                'rule_level': rule_level,
                'rule_id': rule_id,
                'rule_desc': rule_desc,
                'agent_name': agent_name,
                'agent_id': agent_id,
                'agent_ip': agent_ip,
                'src_ip': src_ip,
                'src_port': src_port,
                'dst_ip': dst_ip,
                'dst_port': dst_port,
                'username': username,
                'filepath': filepath,
                'packet_size': packet_size,
                'protocol': protocol
            }
        except:
            return None

    if source_type == "upload" and file_objs:
        # Handle Multiple Files
        for file_obj in file_objs:
            filename = file_obj.name.lower()
            
            # --- JSON / TXT / MD ---
            if filename.endswith(('.json', '.txt', '.md')):
                try:
                    content = file_obj.getvalue().decode("utf-8")
                    for line in content.splitlines():
                        entry = process_log_line(line, filename)
                        if entry: data.append(entry)
                except Exception as e: 
                    st.error(f"Error reading {filename}: {str(e)}")
                    continue # Skip to next file

            # --- CSV ---
            elif filename.endswith('.csv'):
                try:
                    df_csv = pd.read_csv(file_obj)
                    for _, row in df_csv.iterrows():
                        # Dummy mapping for CSV
                        entry = {
                            'source_file': filename,
                            'timestamp': row.get('timestamp', datetime.now()),
                            'rule_level': int(row.get('rule_level', 0)),
                            'rule_desc': row.get('description', 'Unknown Event'),
                            'agent_name': row.get('agent_name', 'csv-agent'),
                            'agent_ip': 'N/A', 'agent_id': 'N/A',
                            'src_ip': row.get('src_ip', 'N/A'),
                            'event_type': 'alert', 'packet_size': 0
                        }
                        data.append(entry)
                except Exception as e:
                    st.error(f"Error reading {filename}: {str(e)}")
            
            # --- XML ---
            elif filename.endswith('.xml'):
                try:
                    tree = ET.parse(file_obj)
                    root = tree.getroot()
                    for log_elem in root.findall('.//log'): 
                        log_dict = {child.tag: child.text for child in log_elem}
                        entry = {
                            'source_file': filename,
                            'timestamp': log_dict.get('timestamp', datetime.now()),
                            'rule_level': int(log_dict.get('level', 0)),
                            'rule_desc': log_dict.get('description', 'XML Event'),
                            'agent_name': log_dict.get('agent', 'xml-agent'),
                            'agent_ip': 'N/A', 'agent_id': 'N/A',
                            'src_ip': log_dict.get('srcip', 'N/A'),
                            'event_type': 'alert', 'packet_size': 0
                        }
                        data.append(entry)
                except Exception as e:
                    st.error(f"Error reading {filename}: {str(e)}")

    elif source_type == "local":
        if os.path.exists('data/alerts.json'):
             with open('data/alerts.json', 'r') as f:
                for line in f:
                    entry = process_log_line(line, "simulator_local")
                    if entry: data.append(entry)

    df = pd.DataFrame(data)
    if not df.empty:
        if 'timestamp' in df.columns: 
            df['timestamp'] = pd.to_datetime(df['timestamp'], errors='coerce')
            df['timestamp'].fillna(datetime.now(), inplace=True)
        else: 
            df['timestamp'] = datetime.now()
        
        df['rule_level'] = pd.to_numeric(df['rule_level'], errors='coerce').fillna(0)
        df['packet_size'] = pd.to_numeric(df['packet_size'], errors='coerce').fillna(0)
        
    return df

# ==========================================
# 5. UI DASHBOARD LAYOUT
# ==========================================

# --- HEADER DENGAN PILIHAN BAHASA ---
st.title(t["page_title"])
st.markdown(t["page_subtitle"])

# --- INPUT SECTION ---
with st.expander(t["data_config_expander"], expanded=True):
    c1, c2 = st.columns([1, 2])
    with c1: 
        # Label statis karena simulator dihapus
        st.markdown(f"**{t['source_label']}**")
        st.info("📂 " + t["source_upload"])
    
    uploaded_files = None
    with c2: 
        uploaded_files = st.file_uploader(t["upload_label"], type=['json', 'txt', 'md', 'csv', 'xml'], accept_multiple_files=True)

    if st.button(t["btn_analyze"], type="primary"):
        with st.spinner("Processing logs & Generating analytics..."):
            if uploaded_files:
                df = parse_data("upload", uploaded_files) 
                file_count = len(uploaded_files)
                
                if not df.empty:
                    df['status'] = df['rule_level'].apply(lambda x: '🚨 THREAT' if x >= 10 else '✅ Normal')
                    st.session_state['df'] = df
                    if 'pdf' in st.session_state: del st.session_state['pdf']
                    st.success(t["success_load"].format(count=len(df), files=file_count))
                else:
                    st.error(t["error_nodata"])
            else:
                st.warning("Please upload at least one file.")

# --- MAIN DASHBOARD CONTENT ---
if 'df' in st.session_state:
    df = st.session_state['df']
    
    # --- ASSET INFORMATION (LOOPING) ---
    unique_agents = df[['agent_name', 'agent_ip', 'agent_id']].drop_duplicates()
    unique_agents = unique_agents[unique_agents['agent_name'] != 'unknown-agent']
    
    if not unique_agents.empty:
        st.markdown(t["asset_info_title"])
        for index, row in unique_agents.iterrows():
            with st.container():
                st.markdown(f"""
                <div style="
                    border:1px solid {border_color}; 
                    padding: 15px; 
                    border-radius: 8px; 
                    margin-bottom: 10px; 
                    background-color: {card_bg};
                    box-shadow: 0 2px 4px rgba(0,0,0,0.1);">
                    <div style="display: flex; justify-content: space-between; align-items: center;">
                            <div style="flex: 1; text-align: center;">
                            <small style="color:{text_color}; opacity: 0.7;">{t['agent_name']}</small><br>
                            <strong style="font-size: 1.1em; color:{metric_val_color};">{row['agent_name']}</strong>
                            </div>
                            <div style="border-left: 1px solid {border_color}; height: 40px; margin: 0 10px;"></div>
                            <div style="flex: 1; text-align: center;">
                            <small style="color:{text_color}; opacity: 0.7;">{t['agent_ip']}</small><br>
                            <strong style="font-size: 1.1em; color:{text_color};">{row['agent_ip']}</strong>
                            </div>
                            <div style="border-left: 1px solid {border_color}; height: 40px; margin: 0 10px;"></div>
                            <div style="flex: 1; text-align: center;">
                            <small style="color:{text_color}; opacity: 0.7;">{t['agent_id']}</small><br>
                            <strong style="font-size: 1.1em; color:{text_color};">{row['agent_id']}</strong>
                            </div>
                            <div style="border-left: 1px solid {border_color}; height: 40px; margin: 0 10px;"></div>
                            <div style="flex: 1; text-align: center;">
                            <small style="color:{text_color}; opacity: 0.7;">{t['agent_status']}</small><br>
                            <strong style="font-size: 1.1em; color:#28a745;">Active</strong>
                            </div>
                    </div>
                </div>
                """, unsafe_allow_html=True)
    
    st.markdown("---")
    
    # --- ROW 1: KPI METRICS ---
    st.subheader(t["kpi_title"])
    total = len(df)
    critical = len(df[df['rule_level'] >= 10])
    integrity_events = len(df[df['event_type'] == 'integrity'])
    auth_fail = len(df[df['rule_desc'].str.contains('authentication failed', case=False, na=False)])
    
    k1, k2, k3, k4 = st.columns(4)
    k1.metric(t["kpi_total"], f"{total:,}", delta=t["delta_analyzed"])
    k2.metric(t["kpi_critical"], f"{critical}", delta=t["delta_action"] if critical>0 else t["delta_safe"], delta_color="inverse")
    k3.metric(t["kpi_integrity"], f"{integrity_events}", help="File Modifications Detected")
    k4.metric(t["kpi_auth"], f"{auth_fail}", help="Brute Force Indicators")
    
    st.markdown("---")
    
    # --- ROW 2: CHARTS ---
    c_left, c_right = st.columns([2, 1])
    
    with c_left:
        st.markdown(t["chart_evolution"])
        timeline = df.resample('1H', on='timestamp').size().reset_index(name='count')
        fig_area = px.area(timeline, x='timestamp', y='count', template=chart_theme, color_discrete_sequence=['#00CC96'])
        fig_area.update_layout(height=350, margin=dict(l=20, r=20, t=30, b=20))
        st.plotly_chart(fig_area, use_container_width=True)
        
    with c_right:
        st.markdown(t["chart_top_rules"])
        top_rules = df['rule_desc'].value_counts().head(5)
        fig_donut = px.pie(values=top_rules.values, names=top_rules.index, hole=0.6, template=chart_theme)
        fig_donut.update_layout(showlegend=False, height=350, margin=dict(l=20, r=20, t=30, b=20))
        st.plotly_chart(fig_donut, use_container_width=True)

    # --- ROW 3: TECHNICAL DETAILS ---
    st.markdown(t["detail_title"])
    tab1, tab2, tab3 = st.tabs([t["tab_summary"], t["tab_ip"], t["tab_raw"]])
    
    with tab1:
        alert_summary = df.groupby(['rule_id', 'rule_desc', 'rule_level']).size().reset_index(name='Count')
        alert_summary = alert_summary.sort_values(['rule_level', 'Count'], ascending=[False, False]).head(15)
        st.dataframe(alert_summary, use_container_width=True, hide_index=True)
        
    with tab2:
        if 'src_ip' in df.columns:
            ip_summary = df['src_ip'].value_counts().reset_index()
            ip_summary.columns = ['Source IP', 'Event Count']
            st.dataframe(ip_summary.head(20), use_container_width=True, hide_index=True)
        else:
            st.info(t["info_no_src_ip"])
            
    with tab3:
        st.dataframe(df.sort_values('timestamp', ascending=False).head(100), use_container_width=True)

    # --- REPORT GENERATOR SECTION ---
    st.markdown("---")
    st.subheader(t["report_title"])
    
    rc1, rc2, rc3, rc4 = st.columns([1, 2, 1, 1])
    with rc1: shift_id = st.number_input(t["input_shift"], 1)
    with rc2: rep_date = st.date_input(t["input_date"], datetime.now())
    with rc3: 
        # Interval 15 menit (step=900 detik)
        start_time = st.time_input(t["input_start"], value=time(0, 0), step=900) 
    with rc4: 
        end_time = st.time_input(t["input_end"], value=time(23, 59), step=900)
    
    ph_btn = st.empty()
    
    if 'pdf' in st.session_state:
        with ph_btn.container():
            cl, cr = st.columns([3,1])
            with cl: st.download_button(t["btn_download"], data=st.session_state['pdf']['data'], file_name=st.session_state['pdf']['name'], mime="application/pdf", type="primary")
            with cr: 
                if st.button(t["btn_new"]): 
                    del st.session_state['pdf']
                    st.rerun()
    else:
        if ph_btn.button(t["btn_generate"]):
            # Filter data based on time
            start_dt = datetime.combine(rep_date, start_time)
            end_dt = datetime.combine(rep_date, end_time)
            df_filtered = df[(df['timestamp'] >= start_dt) & (df['timestamp'] <= end_dt)]
            
            t_start_str = start_time.strftime("%H%M")
            t_end_str = end_time.strftime("%H%M")
            
            # Mengambil semua agent unik dalam range filter yang valid dari SEMUA file
            valid_agents = df_filtered[['agent_name', 'agent_ip', 'agent_id']].drop_duplicates()
            valid_agents = valid_agents[valid_agents['agent_name'] != 'unknown-agent']

            # Pass DataFrame terfilter ke generator
            pdf_bytes = generate_wazuh_report(df_filtered, valid_agents, start_dt.strftime("%Y-%m-%d %H:%M"), end_dt.strftime("%H:%M"), shift_id, t)
            
            fname = f"Security_Report_Shift_{shift_id}_{rep_date}_{t_start_str}-{t_end_str}.pdf"
            st.session_state['pdf'] = {'data': pdf_bytes, 'name': fname}
            st.rerun()

# --- FOOTER ---
st.markdown(f"""
    <div class="footer">
        <p>
            <strong>sigitadi</strong> &copy; 2025 &nbsp;|&nbsp; 
            <a href="https://www.linkedin.com/in/sigitadi/" target="_blank">LinkedIn</a> &bull; 
            <a href="mailto:sigitadi@gmail.com">Gmail</a>
        </p>
        <p class="disclaimer">
            {t["footer_disclaimer"]}
        </p>
    </div>
""", unsafe_allow_html=True)