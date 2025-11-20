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
    page_title="A.R.Y.A | Universal SOC Platform", 
    layout="wide", 
    page_icon="🛡️",
    initial_sidebar_state="collapsed"
)

# --- KAMUS BAHASA (TRANSLATIONS) ---
translations = {
    "id": {
        # Dashboard UI
        "page_title": "🛡️ A.R.Y.A. | Platform Analitik SOC",
        "page_subtitle": "**Advanced Reconnaissance & Yield Analyzer** - Platform Intelijen Keamanan Universal",
        "lang_label": "Bahasa / Language:",
        "data_config_expander": "📂 Sumber Data Log",
        "source_label": "Pilih Sumber:",
        "source_sim": "Simulator Data",
        "source_upload": "Upload File Log (Multi-Format)",
        "upload_label": "Upload Log (JSON/TXT/CSV/XML)",
        "btn_analyze": "🚀 Jalankan Analisis",
        "success_load": "Analisis Selesai: {count} event diproses dari {files} file.",
        "error_nodata": "Data tidak ditemukan atau format file tidak didukung.",
        "asset_info_title": "### 🖥️ Status Aset Terpantau",
        "agent_name": "Nama Host/Agent",
        "agent_ip": "IP Address",
        "agent_id": "ID Aset",
        "agent_status": "Status",
        "warn_no_agent": "Informasi aset tidak ditemukan dalam log.",
        "kpi_title": "📊 Ringkasan Operasional (Global)",
        "kpi_total": "Total Event",
        "kpi_critical": "Ancaman Kritis (High)",
        "kpi_integrity": "Integritas File (FIM)",
        "kpi_auth": "Gagal Login",
        "delta_analyzed": "Dianalisis",
        "delta_action": "Perlu Tindakan",
        "delta_safe": "Stabil",
        "chart_evolution": "#### 📈 Tren Aktivitas Waktu ke Waktu",
        "chart_top_rules": "#### 🛡️ 5 Deteksi Teratas",
        "detail_title": "### 📋 Investigasi Detail",
        "tab_summary": "Ringkasan Alert",
        "tab_ip": "Top Source IP",
        "tab_raw": "Data Mentah",
        "info_no_src_ip": "Data Source IP tidak tersedia.",
        "report_title": "🖨️ Generator Laporan Lanjutan",
        "input_shift": "ID Shift Tim",
        "input_date": "Tanggal Laporan",
        "input_start": "Waktu Mulai",
        "input_end": "Waktu Selesai",
        "btn_download": "⬇️ Download Laporan PDF",
        "btn_generate": "⚙️ Susun Laporan PDF",
        "btn_new": "🔄 Reset Analisis",
        "footer_disclaimer": "Platform Analisis Log Keamanan Universal. Gunakan sesuai prosedur operasional.",
        
        # PDF Report Content
        "pdf_header_title": "Laporan Operasi Keamanan | SOC Report",
        "pdf_footer_text": "Hal {page} | Digenerate oleh A.R.Y.A Intelligence",
        "pdf_agent_section": "Analisis Aset: {agent_name}",
        "pdf_sec1": "1. Identitas Aset & Lingkup Waktu",
        "pdf_agent_name": "Nama Host",
        "pdf_ip_addr": "IP Address",
        "pdf_agent_id": "Asset ID",
        "pdf_period": "Jendela Waktu",
        "pdf_team": "Unit Operasional", 
        "pdf_sec2": "2. Ringkasan Eksekutif (Executive Summary)",
        "pdf_summary_text": "Dalam periode pemantauan {start} s.d {end}, sistem A.R.Y.A telah menganalisis {total} log aktivitas. Tingkat risiko pada aset ini dinilai {risk_level}.\n\nSebanyak {crit} insiden dikategorikan sebagai KRITIS (High Severity). Pola serangan yang paling dominan terdeteksi adalah '{top}', yang mengindikasikan adanya {implication}.",
        "pdf_sec3": "3. Detail Teknis: Deteksi Teratas",
        "pdf_tbl_rule_id": "ID Aturan",
        "pdf_tbl_desc": "Deskripsi Event / Alert",
        "pdf_tbl_level": "Level",
        "pdf_tbl_count": "Jml",
        "pdf_sec4": "4. Analisis Vektor Serangan (Source IP)",
        "pdf_tbl_src_ip": "IP Sumber (Penyerang)",
        "pdf_tbl_total": "Total Akses",
        "pdf_sec5": "5. Integritas Sistem (FIM)",
        "pdf_tbl_time": "Waktu",
        "pdf_tbl_path": "Lokasi File Berubah",
        "pdf_tbl_action": "Aksi",
        "pdf_sec6": "6. Rekomendasi Strategis & Mitigasi",
        "pdf_rec_intro": "Berdasarkan anomali dan pola serangan yang ditemukan, berikut adalah langkah mitigasi yang direkomendasikan:",
        "pdf_crit_title": "RESPON INSIDEN KRITIS",
        "pdf_crit_desc": "Terdeteksi {count} insiden level tinggi. Segera lakukan isolasi host dan forensik pada IP sumber terkait.",
        "pdf_ssh_title": "Penguatan Autentikasi",
        "pdf_ssh_desc": "- Terapkan kebijakan penguncian akun (Account Lockout) dan MFA.\n- Tinjau log autentikasi untuk pola Brute Force.",
        "pdf_fim_title": "Validasi Integritas File",
        "pdf_fim_desc": "- Verifikasi perubahan file sistem yang tercatat. Jika tidak dikenal, lakukan pemulihan dari backup bersih.",
        "pdf_gen_title": "Hardening Sistem Umum",
        "pdf_gen_desc": "- Pastikan patch keamanan terbaru telah diterapkan.\n- Evaluasi aturan Firewall Inbound/Outbound."
    },
    "en": {
        # Dashboard UI
        "page_title": "🛡️ A.R.Y.A. | SOC Analytics Platform",
        "page_subtitle": "**Advanced Reconnaissance & Yield Analyzer** - Comprehensive Security Dashboard",
        "lang_label": "Select Language:",
        "data_config_expander": "📂 Data Source & Configuration",
        "source_label": "Data Source:",
        "source_sim": "Local Simulator",
        "source_upload": "Upload Log (JSON/TXT/MD/CSV/XML)",
        "upload_label": "Upload Log Files (Multi-Select)",
        "btn_analyze": "🚀 Run Analysis",
        "success_load": "Analysis Complete: {count} events processed from {files} files.",
        "error_nodata": "No valid data found or format not supported.",
        "asset_info_title": "### 🖥️ Asset Status (Agent View)",
        "agent_name": "Host Name",
        "agent_ip": "IP Address",
        "agent_id": "Asset ID",
        "agent_status": "Status",
        "warn_no_agent": "No asset information found in logs.",
        "kpi_title": "📊 Executive Summary (Global)",
        "kpi_total": "Total Security Events",
        "kpi_critical": "Critical Threats (High)",
        "kpi_integrity": "Integrity Changes (FIM)",
        "kpi_auth": "Auth Failures",
        "delta_analyzed": "Analyzed",
        "delta_action": "Action Needed",
        "delta_safe": "Stable",
        "chart_evolution": "#### 📈 Alert Evolution Over Time",
        "chart_top_rules": "#### 🛡️ Top 5 Detections",
        "detail_title": "### 📋 Technical Investigation",
        "tab_summary": "Alert Summary",
        "tab_ip": "Top Source IPs",
        "tab_raw": "Raw Data",
        "info_no_src_ip": "Source IP data not available.",
        "report_title": "🖨️ Generate Professional Report",
        "input_shift": "Team Shift ID",
        "input_date": "Report Date",
        "input_start": "Start Time",
        "input_end": "End Time",
        "btn_download": "⬇️ Download PDF Report",
        "btn_generate": "⚙️ Generate PDF",
        "btn_new": "🔄 Reset Analysis",
        "footer_disclaimer": "Universal Security Log Analyzer. Use according to operational procedures.",
        
        # PDF Report Content
        "pdf_header_title": "Security Operations Report | Threat Hunting",
        "pdf_footer_text": "Page {page} | Generated by A.R.Y.A Intelligence",
        "pdf_agent_section": "Asset Analysis: {agent_name}",
        "pdf_sec1": "1. Asset Identity & Scope",
        "pdf_agent_name": "Host Name",
        "pdf_ip_addr": "IP Address",
        "pdf_agent_id": "Asset ID",
        "pdf_period": "Time Window",
        "pdf_team": "Operational Unit",
        "pdf_sec2": "2. Executive Summary",
        "pdf_summary_text": "During the monitoring period {start} to {end}, A.R.Y.A system analyzed {total} activity logs. The risk level for this asset is assessed as {risk_level}.\n\nA total of {crit} incidents were categorized as CRITICAL (High Severity). The most dominant attack pattern detected was '{top}', indicating potential {implication}.",
        "pdf_sec3": "3. Technical Details: Top Detections",
        "pdf_tbl_rule_id": "Rule ID",
        "pdf_tbl_desc": "Event Description",
        "pdf_tbl_level": "Level",
        "pdf_tbl_count": "Qty",
        "pdf_sec4": "4. Attack Vector Analysis (Source IP)",
        "pdf_tbl_src_ip": "Source IP (Attacker)",
        "pdf_tbl_total": "Total Access",
        "pdf_sec5": "5. System Integrity (FIM)",
        "pdf_tbl_time": "Time",
        "pdf_tbl_path": "File Path Modified",
        "pdf_tbl_action": "Action",
        "pdf_sec6": "6. Strategic Recommendations & Mitigation",
        "pdf_rec_intro": "Based on the anomalies and attack patterns discovered, the following mitigation steps are recommended:",
        "pdf_crit_title": "CRITICAL INCIDENT RESPONSE",
        "pdf_crit_desc": "Detected {count} high-severity incidents. Immediately isolate the host and perform forensics on related Source IPs.",
        "pdf_ssh_title": "Authentication Hardening",
        "pdf_ssh_desc": "- Implement Account Lockout policies and MFA.\n- Review authentication logs for Brute Force patterns.",
        "pdf_fim_title": "File Integrity Validation",
        "pdf_fim_desc": "- Verify recorded system file changes. If unrecognized, perform recovery from clean backups.",
        "pdf_gen_title": "General System Hardening",
        "pdf_gen_desc": "- Ensure latest security patches are applied.\n- Evaluate Inbound/Outbound Firewall rules."
    }
}

# --- TOP BAR (LANGUAGE SELECTOR) ---
col_lang1, col_lang2 = st.columns([5, 1])

with col_lang2:
    lang_choice = st.selectbox("🌐 Bahasa/Language", ["Indonesia", "English"], label_visibility="collapsed")
    lang_code = "id" if lang_choice == "Indonesia" else "en"
    t = translations[lang_code] 

# --- HARDCODED DARK THEME (Universal Tool Look) ---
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
    @import url('https://fonts.googleapis.com/css2?family=Roboto:wght@400;700&display=swap');
    html, body, [class*="css"] {{ font-family: 'Roboto', sans-serif; }}
    
    [data-testid="stMetricValue"] {{ 
        font-size: 26px; 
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

# --- 3. CLASS UNIVERSAL REPORT GENERATOR ---
class UniversalPDF(FPDF):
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
        self.cell(50, 8, label, 0, 0)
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
                if len(text_str) > 40: text_str = text_str[:37] + "..."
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

def generate_universal_report(full_df, unique_agents, start_str, end_str, shift_id, trans):
    pdf = UniversalPDF(trans["pdf_header_title"], trans["pdf_footer_text"])

    if unique_agents.empty:
        pdf.add_page()
        pdf.section_title("No Agent Data Available for Report")
        return pdf.output(dest='S').encode('latin-1')

    # --- LOOPING UNTUK SETIAP AGENT ---
    for idx, agent_row in unique_agents.iterrows():
        agent_name = agent_row['agent_name']
        agent_id = agent_row['agent_id']
        agent_ip = agent_row['agent_ip']
        
        df_agent = full_df[full_df['agent_name'] == agent_name]
        if df_agent.empty: continue

        pdf.add_page()
        
        # --- HEADER AGENT ---
        pdf.set_font('Arial', 'B', 16)
        pdf.set_text_color(0, 90, 158)
        title_text = trans["pdf_agent_section"].format(agent_name=agent_name)
        pdf.cell(0, 10, title_text, 0, 1, 'C')
        pdf.ln(5)

        # --- BAGIAN 1: INFO ASET ---
        pdf.section_title(trans["pdf_sec1"])
        pdf.set_fill_color(240, 240, 240)
        pdf.rect(10, pdf.get_y(), 190, 35, 'F') 
        pdf.set_y(pdf.get_y() + 2)
        
        pdf.info_box(trans["pdf_agent_name"], agent_name)
        pdf.info_box(trans["pdf_ip_addr"], agent_ip)
        pdf.info_box(trans["pdf_agent_id"], agent_id)
        pdf.info_box(trans["pdf_period"], f"{start_str} - {end_str}")
        pdf.info_box(trans["pdf_team"], f"Shift {shift_id}") 
        pdf.ln(10)

        # --- BAGIAN 2: RINGKASAN EKSEKUTIF ---
        pdf.section_title(trans["pdf_sec2"])
        total_alerts = len(df_agent)
        critical_alerts = len(df_agent[df_agent['rule_level'] >= 10])
        top_rule = df_agent['rule_desc'].mode()[0] if not df_agent.empty else "None"
        
        # Logika Implikasi (Storytelling)
        implication = "activity needing investigation"
        risk_level = "MODERATE"
        if critical_alerts > 5:
            risk_level = "CRITICAL"
            implication = "active attack attempt or severe misconfiguration"
        elif critical_alerts == 0:
            risk_level = "LOW"
            implication = "routine system noise or scanning"

        summary_text = trans["pdf_summary_text"].format(
            start=start_str,
            end=end_str,
            total=total_alerts,
            crit=critical_alerts,
            top=top_rule,
            risk_level=risk_level,
            implication=implication
        )
        pdf.set_font('Arial', '', 10)
        pdf.multi_cell(0, 6, summary_text)
        pdf.ln(10)

        # --- BAGIAN 3: DETAIL TEKNIS (TOP 10) ---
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
        pdf.add_page() # Pindah halaman untuk rekomendasi agar rapi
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

# --- 4. PARSER DATA (MULTI-FILE & UNIVERSAL) ---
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
                'source_file': source_filename,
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
                    continue 

            # --- CSV (Generic Parser) ---
            elif filename.endswith('.csv'):
                try:
                    df_csv = pd.read_csv(file_obj)
                    for _, row in df_csv.iterrows():
                        entry = {
                            'source_file': filename,
                            'timestamp': row.get('timestamp', datetime.now()),
                            'rule_level': int(row.get('rule_level', 0)),
                            'rule_desc': row.get('description', 'Unknown Event'),
                            'agent_name': row.get('agent_name', 'csv-agent'),
                            'agent_ip': row.get('agent_ip', 'N/A'), 
                            'agent_id': row.get('agent_id', 'N/A'),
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
    with c1: source = st.radio(t["source_label"], [t["source_sim"], t["source_upload"]])
    uploaded_files = None 
    
    if source == t["source_upload"]:
        with c2: uploaded_files = st.file_uploader(t["upload_label"], type=['json', 'txt', 'md', 'csv', 'xml'], accept_multiple_files=True)

    if st.button(t["btn_analyze"], type="primary"):
        with st.spinner("Processing logs & Generating analytics..."):
            if source == t["source_upload"]:
                df = parse_data("upload", uploaded_files) 
                file_count = len(uploaded_files) if uploaded_files else 0
            else: 
                df = parse_data("local")
                file_count = 1
            
            if not df.empty:
                df['status'] = df['rule_level'].apply(lambda x: '🚨 THREAT' if x >= 10 else '✅ Normal')
                st.session_state['df'] = df
                if 'pdf' in st.session_state: del st.session_state['pdf']
                st.success(t["success_load"].format(count=len(df), files=file_count))
            else:
                st.error(t["error_nodata"])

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
            
            # LOGIC: GABUNG SEMUA FILE JADI SATU LAPORAN BESAR (GROUP BY AGENT)
            # Mengambil semua agent unik dalam range filter yang valid dari SEMUA file
            valid_agents = df_filtered[['agent_name', 'agent_ip', 'agent_id']].drop_duplicates()
            valid_agents = valid_agents[valid_agents['agent_name'] != 'unknown-agent']

            # Pass DataFrame terfilter ke generator
            pdf_bytes = generate_universal_report(df_filtered, valid_agents, start_dt.strftime("%Y-%m-%d %H:%M"), end_dt.strftime("%H:%M"), shift_id, t)
            
            fname = f"Security_Ops_Report_Shift_{shift_id}_{rep_date}_{t_start_str}-{t_end_str}.pdf"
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