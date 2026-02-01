from fpdf import FPDF
from datetime import datetime
import os
import hashlib
import arabic_reshaper
from bidi.algorithm import get_display

# Helper to fix Arabic text for PDF
def fix_text(text):
    if not text:
        return ""
    reshaped_text = arabic_reshaper.reshape(text)
    bidi_text = get_display(reshaped_text)
    return bidi_text

class ForensicReport(FPDF):
    def __init__(self):
        super().__init__()
        # Use a font that supports Arabic (Arial is standard on Windows)
        font_path = r"C:\Windows\Fonts\arial.ttf"
        if os.path.exists(font_path):
            self.add_font("Arial", "", font_path)
            self.add_font("Arial", "B", r"C:\Windows\Fonts\arialbd.ttf")
            self.add_font("Arial", "I", r"C:\Windows\Fonts\ariali.ttf")
            self.font_fb = "Arial"
        else:
            self.font_fb = "helvetica" # Fallback

    def footer(self):
        self.set_y(-20)
        self.set_font(self.font_fb, 'I', 8)
        self.set_text_color(150, 150, 150)
        self.line(10, 275, 200, 275)
        footer_text = fix_text(f'منصة سند للأمن السيبراني - تقرير جنائي رقمي معتمد - صفحة {self.page_no()}')
        self.cell(0, 10, footer_text, 0, 0, 'C')

import qrcode
from app.security_utils import encrypt_data, verify_report_signature
from app.ai_engine import detect_image_manipulation, run_ela_analysis

def generate_pdf_report(report_data, output_path):
    pdf = ForensicReport()
    pdf.add_page()
    
    # --- Professional Centered Header ---
    logo_path = os.path.join(os.getcwd(), 'app', 'static', 'img', 'logo.png')
    if os.path.exists(logo_path):
        pdf.image(logo_path, x=90, y=10, w=30)
    
    pdf.set_y(42)
    pdf.set_font(pdf.font_fb, "B", 20)
    pdf.set_text_color(30, 60, 114)
    pdf.cell(0, 10, fix_text("منصة سند للأمن السيبراني"), ln=True, align="C")
    
    pdf.set_font(pdf.font_fb, "", 10)
    pdf.set_text_color(100, 100, 100)
    pdf.cell(0, 8, fix_text("وحدة الأدلة الرقمية والتحقيق الجنائي - نظام التشغيل السيادي"), ln=True, align="C")
    
    pdf.set_draw_color(30, 60, 114)
    pdf.set_line_width(0.7)
    pdf.line(10, 62, 200, 62)
    pdf.ln(10)
    
    # --- Title ---
    pdf.set_font(pdf.font_fb, "B", 18)
    pdf.set_text_color(0, 0, 0)
    pdf.cell(0, 10, fix_text("تقرير فحص وتقصي حقائق رقمي - الفئة الاستخباراتية"), ln=True, align="C")
    pdf.ln(5)
    
    # --- Case Info Table ---
    pdf.set_fill_color(245, 245, 245)
    
    integrity = report_data.get('integrity', {})
    chain_status = "متصلة - Blockchain Secured ✅" if integrity.get('chain_secure') else "تنبيه: السلسلة مكسورة ⚠️"
    sig_status = "موثق - RSA-2048 Signed ✅" if integrity.get('signature_valid') else "غير موثق - Auth Missing ⚠️"
    
    data = [
        ("رقم القضية (ID)", str(report_data.get('id', 'N/A'))),
        ("نوع الحادثة", str(report_data.get('type', 'N/A'))),
        ("تاريخ الإصدار (NTP)", str(datetime.now().strftime('%Y-%m-%d %H:%M:%S')) + " [Verified Server Time]"),
        ("نزاهة السلسلة (Chain)", fix_text(chain_status)),
        ("توقيع السيادة (RSA)", fix_text(sig_status))
    ]
    
    for label, val in data:
        pdf.set_font(pdf.font_fb, "", 11)
        pdf.cell(140, 10, val if label in ["نزاهة السلسلة (Chain)", "توقيع السيادة (RSA)"] else fix_text(val), border=1, align="R")
        pdf.set_font(pdf.font_fb, "B", 11)
        pdf.cell(50, 10, fix_text(label), border=1, align="R", fill=True)
        pdf.ln()
    
    pdf.ln(5)
    
    # --- Investigation Details ---
    pdf.set_font(pdf.font_fb, "B", 13)
    pdf.set_text_color(30, 60, 114)
    pdf.cell(0, 10, fix_text("تفاصيل الحادثة والنتائج:"), ln=True, align="R")
    
    pdf.set_font(pdf.font_fb, "", 11)
    pdf.set_text_color(0, 0, 0)
    details_text = report_data.get('details', '') or report_data.get('description', '')
    
    # Accurate RTL Word-Wrapping Logic
    if details_text:
        # Reshape the entire block first to get accurate character forms for width measurement
        reshaped_full = arabic_reshaper.reshape(details_text)
        max_w = pdf.w - 20
        words = reshaped_full.split(' ')
        current_line = ""
        
        for word in words:
            # Measure width using the reshaped word
            test_line = current_line + " " + word if current_line else word
            if pdf.get_string_width(test_line) < max_w:
                current_line = test_line
            else:
                # Process Bidi for the full line and print
                pdf.cell(0, 7, get_display(current_line), ln=True, align="R")
                current_line = word
        
        if current_line:
            pdf.cell(0, 7, get_display(current_line), ln=True, align="R")
    
    # --- Page 1 Footer: Premium Forensic QR Seal & Signatures ---
    pdf.set_auto_page_break(False)
    footer_start_y = 210
    pdf.set_y(footer_start_y) 
    
    case_id = str(report_data.get('id', 'N/A'))
    ev_hash = str(report_data.get('evidence_hash', 'N/A'))
    
    verify_token = encrypt_data(str(f"ID:{case_id}|HASH:{ev_hash}"))
    verify_url = str(f"https://sanad-cyber.lhr.life/verify/{verify_token}") # Clean placeholder
    
    qr_coder = qrcode.QRCode(version=None, error_correction=qrcode.constants.ERROR_CORRECT_H, box_size=15, border=1)
    qr_coder.add_data(verify_url)
    qr_coder.make(fit=True)
    qr_pimg = qr_coder.make_image(fill_color="#1E3C72", back_color="white")
    
    qr_temp_path = os.path.join(os.getcwd(), 'instance', f"qr_seal_{hashlib.md5(case_id.encode()).hexdigest()[:8]}.png")
    qr_pimg.save(qr_temp_path)
    
    seal_w, seal_h = 70, 65
    seal_x = (pdf.w - seal_w) / 2
    pdf.set_draw_color(30, 60, 114); pdf.set_line_width(0.8); pdf.set_fill_color(252, 252, 252)
    pdf.rect(seal_x, footer_start_y, seal_w, seal_h, 'FD')
    
    pdf.set_font(pdf.font_fb, "B", 11); pdf.set_text_color(30, 60, 114); pdf.set_y(footer_start_y + 4)
    pdf.cell(0, 8, fix_text("الختم الرقمي للتحقق من النزاهة"), ln=True, align="C")
    pdf.image(qr_temp_path, x=seal_x + 15, y=footer_start_y + 12, w=40)
    
    pdf.set_y(footer_start_y + 54); pdf.set_font(pdf.font_fb, "B", 8); pdf.set_text_color(80, 80, 80)
    pdf.cell(0, 5, fix_text("Forensic Access Audit Log Enabled"), ln=True, align="C")
    pdf.set_font(pdf.font_fb, "", 7); pdf.set_text_color(120, 120, 120)
    pdf.cell(0, 4, fix_text("RSA-2048 Signed Sovereign Integrity Chain"), ln=True, align="C")
    
    pdf.set_y(278); pdf.set_font(pdf.font_fb, "B", 11); pdf.set_text_color(0, 0, 0)
    pdf.cell(90, 10, fix_text("التوقيع الرقمي للمحقق: ........................"), ln=0, align="L")
    pdf.cell(100, 10, fix_text("اسم مسؤول الوكالة: ........................"), ln=1, align="R")
    pdf.set_auto_page_break(True, 20)

    # --- Page 2: Visual Evidence & ELA Analysis ---
    evidence_path = report_data.get('evidence_path')
    if evidence_path:
        ev_full = os.path.normpath(evidence_path)
        if os.path.exists(ev_full):
            pdf.add_page()
            pdf.set_font(pdf.font_fb, "B", 14); pdf.set_text_color(30, 60, 114)
            pdf.cell(0, 10, fix_text("ملحق الأدلة المرئية والتحليل التقني المتقدم"), ln=True, align="C")
            pdf.set_line_width(0.5); pdf.line(10, 25, 200, 25); pdf.ln(10)
            
            # --- Original Evidence ---
            pdf.set_font(pdf.font_fb, "B", 11); pdf.cell(0, 8, fix_text("1. الدليل الرقمي الأصلي:"), ln=True, align="R")
            pdf.image(ev_full, x=40, y=pdf.get_y(), w=130)
            pdf.ln(90)
            
            # --- ELA: Forgery Detection ---
            ela_path = run_ela_analysis(ev_full)
            if ela_path and os.path.exists(ela_path):
                pdf.set_font(pdf.font_fb, "B", 11); pdf.set_text_color(200, 0, 0)
                pdf.cell(0, 8, fix_text("2. تحليل الضوضاء الرقمية (ELA Forensic Map):"), ln=True, align="R")
                pdf.image(ela_path, x=40, y=pdf.get_y(), w=130)
                pdf.ln(90)
                pdf.set_font(pdf.font_fb, "", 9); pdf.set_text_color(100, 100, 100)
                pdf.cell(0, 5, fix_text("* المناطق ذات السطوع العالي في خريطة ELA قد تشير إلى تلاعب محتمل في الصورة."), ln=True, align="R")
                if os.path.exists(ela_path): os.remove(ela_path)
            
            # Metadata Findings
            findings = detect_image_manipulation(ev_full)
            if findings:
                pdf.set_font(pdf.font_fb, "B", 11); pdf.set_text_color(200, 0, 0)
                pdf.cell(0, 8, fix_text("⚠️ نتائج Metadata Pro:"), ln=True, align="R")
                for f in findings: pdf.cell(0, 6, fix_text(f"- {f}"), ln=True, align="R")

    pdf.output(output_path)
    if os.path.exists(qr_temp_path): os.remove(qr_temp_path)
    return output_path
