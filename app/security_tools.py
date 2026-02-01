import zxcvbn
import requests
import os

VT_API_KEY = os.environ.get("VT_API_KEY")
HIBP_API_KEY = os.environ.get("HIBP_API_KEY")

def scan_url(url):
    """
    Scans a URL for threats using VirusTotal API.
    """
    if not VT_API_KEY:
        # Fallback to local heuristic if API key is missing
        suspicious_keywords = ['free-money', 'login-verify', 'account-update', 'ngrok.io']
        is_suspicious = any(keyword in url.lower() for keyword in suspicious_keywords)
        return {
            'safe': not is_suspicious,
            'risk_level': 'High' if is_suspicious else 'Low',
            'details': 'Detected suspicious keywords (Heuristic).' if is_suspicious else 'No threats detected (Heuristic).'
        }

    # Real VT API Call (Integrated Engine)
    try:
        api_url = f"https://www.virustotal.com/api/v3/urls"
        headers = {"x-apikey": VT_API_KEY}
        # Step 1: Submit URL
        requests.post(api_url, data={"url": url}, headers=headers)
        
        # Step 2: Get Report (using base64 encoded URL for VT API v3)
        import base64
        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        report_url = f"https://www.virustotal.com/api/v3/urls/{url_id}"
        response = requests.get(report_url, headers=headers)
        
        if response.status_code == 200:
            result = response.json()['data']['attributes']['last_analysis_stats']
            malicious = result.get('malicious', 0)
            total = sum(result.values())
            
            return {
                'safe': malicious == 0,
                'risk_level': 'High' if malicious > 0 else 'Low',
                'details': f"تم فحص الرابط عبر {total} محرك حماية عالمي. عدد المحركات التي صنفته كخبيث: {malicious}",
                'vendor_stats': result
            }
    except Exception as e:
        return {'safe': False, 'risk_level': 'Error', 'details': f"خطأ في الاتصال بالخدمة العالمية: {str(e)}"}

    return {'safe': False, 'risk_level': 'API_PENDING', 'details': 'جاري جلب البيانات من السيرفرات العالمية...'}

def check_breach(email):
    """
    Checks if an email acts in known breaches using HaveIBeenPwned API.
    """
    if not HIBP_API_KEY:
        # Mocking for demo
        mock_breaches = {'test@example.com': ['LinkedIn', 'Adobe'], 'victim@site.com': ['Collection #1']}
        if email in mock_breaches:
            return {'breached': True, 'count': len(mock_breaches[email]), 'sources': mock_breaches[email]}
        return {'breached': False, 'count': 0, 'sources': []}

    # Real HIBP Call
    try:
        api_url = f"https://haveibeenpwned.com/api/v3/breachedaccount/{email}"
        headers = {"hibp-api-key": HIBP_API_KEY, "user-agent": "Sanad-Cyber-App"}
        response = requests.get(api_url, headers=headers)
        if response.status_code == 200:
            breaches = response.json()
            return {'breached': True, 'count': len(breaches), 'sources': [b['Name'] for b in breaches]}
        elif response.status_code == 404:
            return {'breached': False, 'count': 0, 'sources': []}
    except Exception:
        pass
    
    return {'breached': False, 'count': 0, 'sources': [], 'error': 'API limit or error'}

def analyze_password(password):
    """
    Analyzes password strength using zxcvbn.
    """
    result = zxcvbn.zxcvbn(password)
    return {
        'score': result['score'],
        'feedback': result['feedback']['warning'] or "كلمة المرور جيدة.",
        'crack_time_display': result['crack_times_display']['offline_slow_hashing_1e4_per_second']
    }
