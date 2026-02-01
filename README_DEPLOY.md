# دليل النشر الدائم - Sanad Cyber Permanent Deployment

لقد قمنا بتجهيز ملف مضغوط باسم `sanad_cyber_production.zip` في مجلد المشروع. هذا الملف يحتوي على كل ما تحتاجه للحصول على رابط لا ينقطع أبداً.

## الخيار الأول: النشر عبر Render (موصى به)
1. قم بإنشاء حساب في [Render.com](https://render.com).
2. اختر **New +** ثم **Web Service**.
3. قم برفع محتويات الملف المضغوط إلى مستودع (Repository) في GitHub أو ارفع الملف مباشرة إذا كانت النسخة تدعم ذلك.
4. في إعدادات Render:
   - **Runtime**: `Python`
   - **Build Command**: `pip install -r requirements.txt`
   - **Start Command**: `gunicorn wsgi:app`

## الخيار الثاني: النشر عبر PythonAnywhere
1. قم بإنشاء حساب في [PythonAnywhere](https://www.pythonanywhere.com).
2. اذهب إلى قسم **Files** وارفع ملف `sanad_cyber_production.zip` ثم قم بفك ضغطه.
3. اذهب إلى قسم **Web** وانشئ تطبيق Flask جديد.
4. قم بتعديل ملف الـ WSGI الخاص بهم ليكون كالتالي:
```python
import sys
path = '/home/yourusername/sanad-cyber'
if path not in sys.path:
    sys.path.append(path)
from wsgi import app as application
```

> [!IMPORTANT]
> بعد النشر، ستحصل على رابط دائم (مثلاً `sanad-cyber.onrender.com`) يظل يعمل 24/7 دون الحاجة لجهازك الشخصي.
