import re
import os
from urllib.parse import urlparse
try:
    import numpy as np
except ImportError:
    np = None
try:
    from sklearn.ensemble import RandomForestClassifier
    SKLEARN_AVAILABLE = True
except ImportError:
    SKLEARN_AVAILABLE = False

try:
    import cv2
    CV2_AVAILABLE = True
except ImportError:
    CV2_AVAILABLE = False

try:
    from PIL import Image
    from PIL.ExifTags import TAGS
    PILLOW_AVAILABLE = True
except ImportError:
    PILLOW_AVAILABLE = False

# --- Machine Learning Model (Pre-trained Concept) ---
def extract_url_features(url):
    """
    Extracts numerical features for the ML model.
    """
    parsed = urlparse(url)
    domain = parsed.netloc
    path = parsed.path
    
    return [
        len(url),                       # Total Length
        domain.count('.'),              # Dot Count
        url.count('-'),                 # Hyphen Count
        sum(c.isdigit() for c in url),  # Digit Count
        len(path),                      # Path Length
        1 if parsed.scheme == 'https' else 0 # SSL status
    ]

# Setup a dummy model for the demo (in production, load a saved .joblib model)
if SKLEARN_AVAILABLE:
    # Training with synthetic data representing common phishing vs safe patterns
    X_train = np.array([
        [100, 4, 3, 15, 50, 0], # Malicious
        [20, 1, 0, 0, 5, 1],    # Safe
        [80, 3, 5, 10, 30, 0],  # Malicious
        [25, 2, 0, 2, 10, 1],   # Safe
    ])
    y_train = np.array([1, 0, 1, 0]) # 1: Malicious, 0: Safe
    clf = RandomForestClassifier(n_estimators=10)
    clf.fit(X_train, y_train)

# --- Classification Logic (Intelligent Filtering) ---
CRIME_KEYWORDS = {
    'ابتزاز إلكتروني': ['تهديد', 'صور', 'بالمجهول', 'ابتزاز', 'مقابل', 'فضيحة', 'نشر', 'يهدد'],
    'انتحال شخصية': ['حسابي', 'انتحل', 'بإسمي', 'مزور', 'تقليد', 'يدعي', 'بصفتي'],
    'احتيال مالي': ['بنك', 'بطاقة', 'رصيد', 'مسابقة', 'جائزة', 'فلوس', 'تحويل', 'نصب', 'ربح'],
    'سرقة بيانات': ['تهكير', 'دخول', 'باسورد', 'جهازي', 'اختراق', 'تجسس', 'بيانات', 'تسريب']
}

def classify_crime(description):
    if not description: return "أخرى"
    scores = {crime: 0 for crime in CRIME_KEYWORDS}
    text = description.lower()
    for crime, keywords in CRIME_KEYWORDS.items():
        for kw in keywords:
            if kw in text: scores[crime] += 2
    max_score = max(scores.values())
    return [k for k, v in scores.items() if v == max_score][0] if max_score > 0 else "أخرى"

# --- Advanced AI Analysis Hub ---
def analyze_link_features(url):
    """
    Combines Heuristics + Scikit-Learn Model.
    """
    score = 0
    reasons = []
    
    # 1. Scikit-Learn Prediction
    if SKLEARN_AVAILABLE:
        features = np.array([extract_url_features(url)])
        ml_prob = clf.predict_proba(features)[0][1] * 100
        if ml_prob > 50:
            reasons.append(f"الذكاء الاصطناعي (ML) يتوقع خطورة بنسبة {ml_prob:.1f}%")
            score += ml_prob * 0.6
    
    # 2. Heuristics
    try:
        parsed = urlparse(url)
        if parsed.scheme == 'http':
            score += 30
            reasons.append("نقص التشفير (HTTP)")
        if len(parsed.netloc.split('.')) > 3:
            score += 20
            reasons.append("نطاقات فرعية مبالغ فيها (Subdomain Flooding)")
    except: pass

    result_class = 'High Risk' if score > 60 else ('Medium Risk' if score > 30 else 'Safe')
    return {'risk_score': min(score, 100), 'reasons': reasons, 'classification': result_class}

def analyze_media_authenticity(file_stream, filename):
    """
    Deepfake Detection (OpenCV + Pillow EXIF).
    """
    score = 5
    findings = []
    metadata = {}
    is_image = filename.split('.')[-1].lower() in ['jpg', 'jpeg', 'png', 'webp']

    # 1. Forensic EXIF Analysis (The Secret Edge)
    if is_image and PILLOW_AVAILABLE:
        try:
            img = Image.open(file_stream)
            exif = img.getexif()
            if not exif:
                score += 40
                findings.append("⚠️ تنبيه أحمر: الصورة خالية تماماً من بيانات EXIF (بيانات الكاميرا الأصلية)")
            else:
                findings.append("✅ تم العثور على بيانات فوقية (Metadata) أصلية")
            file_stream.seek(0)
        except: pass

    # 2. Pixel/Lighting Consistency (OpenCV)
    if is_image and CV2_AVAILABLE:
        try:
            file_bytes = np.frombuffer(file_stream.read(), np.uint8)
            img_cv = cv2.imdecode(file_bytes, cv2.IMREAD_COLOR)
            if img_cv is not None:
                # Analyze Laplacian variance (Blurriness/Ghosting in Deepfakes)
                lap_var = cv2.Laplacian(img_cv, cv2.CV_64F).var()
                if lap_var < 100:
                    score += 20
                    findings.append("نعومة غير طبيعية في التفاصيل (مؤشر تنعيم بالذكاء الاصطناعي)")
            file_stream.seek(0)
        except: pass

    # 3. Signature Matching
    content_peek = file_stream.read(4096).lower()
    file_stream.seek(0)
    if any(sig in content_peek for sig in [b'dall-e', b'midjourney', b'stability.ai']):
        score += 50
        findings.append("تم اكتشاف بصمة برمجية لمحرك توليد صور")

    is_ai = score > 45
    return {
        'ai_probability': min(score, 100),
        'is_ai_generated': is_ai,
        'label': 'محتوى مولد آلياً' if is_ai else 'صورة حقيقية',
        'findings': findings
    }

def detect_image_manipulation(image_path):
    """
    Metadata Pro: Searches for signatures of image editing software in EXIF data.
    """
    if not PILLOW_AVAILABLE or not os.path.exists(image_path):
        return None
    
    findings = []
    suspicious_tools = ['photoshop', 'picsart', 'gimp', 'canvas', 'snapseed', 'lightroom', 'adobe']
    
    try:
        img = Image.open(image_path)
        exif_data = img.getexif()
        if exif_data:
            for tag_id in exif_data:
                tag = TAGS.get(tag_id, tag_id)
                data = str(exif_data.get(tag_id)).lower()
                
                for tool in suspicious_tools:
                    if tool in data:
                        findings.append(f"تم اكتشاف أثر لبرنامج تعديل: {tool.capitalize()} (Tag: {tag})")
        
        # Also check for 'Software' tag directly
        software = exif_data.get(0x0133) # Software tag ID
        if software:
            s_low = str(software).lower()
            for tool in suspicious_tools:
                if tool in s_low:
                    findings.append(f"تنبيه استخباراتي: البرنامج المستخدم في المعالجة هو {tool.capitalize()}")

    except Exception as e:
        print(f"Metadata Pro error: {e}")
        
    return findings if findings else None

def run_ela_analysis(image_path, quality=90):
    """
    Error Level Analysis (ELA): Identifies areas of different compression levels in an image.
    Used to detect composite images/tampering at the pixel level.
    """
    if not PILLOW_AVAILABLE or not os.path.exists(image_path):
        return None
    
    ela_filename = f"ela_{os.path.basename(image_path)}"
    ela_path = os.path.join(os.getcwd(), 'instance', ela_filename)
    
    try:
        im = Image.open(image_path).convert('RGB')
        
        # Save at a specific quality level
        resaved_path = f"{ela_path}_tmp.jpg"
        im.save(resaved_path, 'JPEG', quality=quality)
        resaved_im = Image.open(resaved_path)
        
        # Compute pixel difference
        # ELA = (Original - Resaved) * Scale
        from PIL import ImageChops
        diff = ImageChops.difference(im, resaved_im)
        
        # Scale to make it visible
        extrema = diff.getextrema()
        max_diff = max([ex[1] for ex in extrema])
        if max_diff == 0:
            scale = 1
        else:
            scale = 255.0 / max_diff
        
        ela_im = ImageChops.multiply(diff, Image.new('RGB', im.size, (int(scale), int(scale), int(scale))))
        ela_im.save(ela_path)
        
        # Cleanup temp resaved file
        if os.path.exists(resaved_path): os.remove(resaved_path)
        
        return ela_path
    except Exception as e:
        print(f"ELA Analysis Error: {e}")
        return None
