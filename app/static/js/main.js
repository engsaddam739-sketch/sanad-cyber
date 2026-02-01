// Sanad Cyber Frontend Logic

async function postData(url, data) {
    const response = await fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(data)
    });
    return response.json();
}

async function scanUrl() {
    const url = document.getElementById('urlInput').value;
    const resultDiv = document.getElementById('urlResult');

    if (!url) return;
    resultDiv.className = 'alert mt-2 alert-info shadow-sm';
    resultDiv.innerHTML = '<span class="spinner-border spinner-border-sm"></span> جاري التحليل بـ Scikit-Learn و VirusTotal...';
    resultDiv.classList.remove('d-none');

    try {
        const data = await postData('/api/scan-url', { url });
        const ai = data.ai_analysis;

        resultDiv.className = data.safe ? 'alert mt-2 alert-success border-start border-4 border-success' : 'alert mt-2 alert-danger border-start border-4 border-danger';

        let vendorInfo = ``;
        if (data.vendor_stats) {
            vendorInfo = `<div class="x-small mt-1 text-muted">إجماع المحركات العالمية: ${data.vendor_stats.malicious} من أصل ${data.vendor_stats.malicious + data.vendor_stats.harmless}</div>`;
        }

        resultDiv.innerHTML = `
            <div class="d-flex justify-content-between align-items-center">
                <strong>النتيجة: ${data.risk_level}</strong>
                <span class="badge bg-dark">AI Confidence: ${ai.risk_score.toFixed(1)}%</span>
            </div>
            ${vendorInfo}
            <hr class="my-2">
            <ul class="x-small mb-0 ps-3">
                ${ai.reasons.map(r => `<li>${r}</li>`).join('')}
            </ul>
        `;
    } catch (e) {
        resultDiv.textContent = 'فشل الاتصال بالمحركات العالمية.';
    }
}

// AI Crime Suggestion
document.getElementById('crimeDesc').addEventListener('blur', async (e) => {
    const desc = e.target.value;
    if (desc.length < 10) return;

    const suggestionSpan = document.getElementById('aiSuggestion');
    suggestionSpan.innerHTML = '<span class="spinner-border spinner-border-sm"></span> جاري تحليل النص...';

    try {
        const data = await postData('/api/suggest-crime', { description: desc });
        if (data.suggestion) {
            suggestionSpan.innerHTML = `الذكاء الاصطناعي يقترح: <strong>${data.suggestion}</strong> <a href="#" onclick="setCrimeType('${data.suggestion}')" class="ms-2 badge bg-primary text-decoration-none">تطبيق</a>`;
        }
    } catch (e) {
        suggestionSpan.textContent = '';
    }
});

async function detectAiMedia() {
    const fileInput = document.getElementById('mediaInput');
    const resultDiv = document.getElementById('mediaResult');

    if (fileInput.files.length === 0) return;

    const file = fileInput.files[0];
    const formData = new FormData();
    formData.append('file', file);

    resultDiv.className = 'alert mt-2 alert-info shadow-sm';
    resultDiv.innerHTML = '<span class="spinner-border spinner-border-sm"></span> تحليل الطبقات البكسلية والـ Metadata...';
    resultDiv.classList.remove('d-none');

    try {
        const response = await fetch('/api/detect-ai-media', {
            method: 'POST',
            body: formData
        });
        const data = await response.json();

        resultDiv.className = data.is_ai_generated ? 'alert mt-2 alert-warning border-start border-4 border-warning' : 'alert mt-2 alert-success border-start border-4 border-success';
        resultDiv.innerHTML = `
            <div class="d-flex justify-content-between align-items-center mb-1">
                <strong>النتيجة: ${data.label}</strong>
                <span class="badge bg-primary">${data.ai_probability}% AI Probability</span>
            </div>
            <div class="x-small fw-bold mb-1">التحليل الجنائي للـ Metadata:</div>
            <ul class="x-small mb-0 ps-3">
                ${data.findings.map(f => `<li>${f}</li>`).join('')}
            </ul>
        `;
    } catch (e) {
        resultDiv.textContent = 'حدث خطأ في معالجة الملف.';
        resultDiv.className = 'alert mt-2 alert-danger';
    }
}

function setCrimeType(type) {
    document.getElementById('crimeType').value = type;
}

async function analyzePassword() {
    const password = document.getElementById('passwordInput').value;
    const resultDiv = document.getElementById('passwordResult');

    if (!password) return;

    try {
        const data = await postData('/api/analyze-password', { password });

        const colors = ['bg-danger', 'bg-warning', 'bg-info', 'bg-primary', 'bg-success'];
        const scoreColor = colors[data.score] || 'bg-secondary';

        resultDiv.className = 'alert mt-2 alert-secondary shadow-sm';
        resultDiv.classList.remove('d-none');
        resultDiv.innerHTML = `
            <div class="progress mb-2" style="height: 10px; border-radius: 5px;">
                <div class="progress-bar ${scoreColor} progress-bar-striped progress-bar-animated" style="width: ${(data.score + 1) * 20}%"></div>
            </div>
            <small class="fw-bold">${data.feedback}</small><br>
            <small>الوقت لكسره هجومياً: <span class="text-danger fw-bold">${data.crack_time_display}</span></small>
        `;
    } catch (e) {
        console.error(e);
    }
}

async function checkBreach() {
    const email = document.getElementById('emailInput').value;
    const resultDiv = document.getElementById('breachResult');

    if (!email) return;

    try {
        const data = await postData('/api/check-breach', { email });

        if (data.breached) {
            resultDiv.className = 'alert mt-2 alert-danger border-start border-5 border-danger';
            resultDiv.innerHTML = `⚠️ <strong>خطر!</strong> وجدنا بريدك في <strong>${data.count}</strong> تسريبات:<br><code>${data.sources.join(', ')}</code>`;
        } else {
            resultDiv.className = 'alert mt-2 alert-success border-start border-5 border-success';
            resultDiv.innerHTML = '✅ <strong>آمن:</strong> لم نعثر على أي تسريب مرتبط بهذا البريد في قواعد البيانات العالمية.';
        }
        resultDiv.classList.remove('d-none');
    } catch (e) {
        console.error(e);
    }
}

async function submitReport(event) {
    event.preventDefault();
    const type = document.getElementById('crimeType').value;
    const desc = document.getElementById('crimeDesc').value;
    const resultDiv = document.getElementById('reportResult');

    const fileInput = document.getElementById('evidenceFile');

    // Use FormData for file uploads
    const formData = new FormData();
    formData.append('type', type);
    formData.append('description', desc);
    if (fileInput.files.length > 0) {
        formData.append('evidence_file', fileInput.files[0]);
    }

    try {
        const response = await fetch('/api/report-incident', {
            method: 'POST',
            body: formData
        });
        const data = await response.json();

        resultDiv.classList.remove('d-none');
        resultDiv.className = 'alert mt-3 p-4 border-0 shadow-lg bg-dark text-white rounded-4 forensic-success-box';
        resultDiv.innerHTML = `
            <div class="text-end">
                <div class="d-flex align-items-center mb-3">
                    <i class="bi bi-shield-check-fill text-success fs-1 me-3"></i>
                    <h4 class="mb-0 fw-bold text-success">تم استلام البلاغ السيادي بنجاح</h4>
                </div>
                <p class="lead small mb-4">
                    عزيزي المستخدم الموقر،<br>
                    نحيطكم علماً بأن نظام (سَنَد) قد استلم بلاغكم بنجاح عبر بوابة الهوية الرقمية السيادية. يجري الآن معالجة الأدلة المرفوعة من قبل محرك التحليل الجنائي لضمان نزاهة البيانات.
                </p>
                
                <div class="bg-black bg-opacity-50 p-3 rounded-3 mb-4 font-monospace x-small border border-success border-opacity-25">
                    <div class="text-info fw-bold mb-2 border-bottom border-info border-opacity-25 pb-1">تفاصيل الاستلام المبدئي:</div>
                    <div class="mb-1"><span class="text-secondary">حالة الرفع:</span> <span class="text-success fw-bold">تم الاستلام بنجاح</span></div>
                    <div class="mb-1"><span class="text-secondary">بروتوكول التأمين:</span> <span class="text-warning">مفعل (Secure Access Protocol Enabled)</span></div>
                    <div class="mb-1"><span class="text-secondary">رقم البلاغ (SHA256):</span> <span class="text-white">${data.report.id}</span></div>
                    <div><span class="text-secondary">بصمة الدليل الأساسية:</span> <span class="text-white">${data.report.evidence_hashes[0] || 'N/A'}</span></div>
                </div>

                <div class="alert alert-info bg-info bg-opacity-10 border-0 p-3 mb-4 rounded-3 d-flex align-items-start">
                    <i class="bi bi-info-circle-fill me-2 fs-5"></i>
                    <div>
                        <strong class="d-block mb-1">الإجراء القادم:</strong>
                        <span class="small text-secondary">سيتم إرسال تقرير فني مفصل إلى بريدكم الإلكتروني فور انتهاء عملية الفحص الجنائي الرقمي.</span>
                    </div>
                </div>

                <div class="text-center border-top border-secondary pt-3 mt-2">
                    <p class="x-small text-muted mb-3">شكراً لثقتكم بمنظومة سَنَد.<br>إدارة الدعم التقني والأمن السيبراني</p>
                    <a href="/user-dashboard" class="btn btn-success rounded-pill px-5 fw-bold shadow-sm">الانتقال إلى البوابة الشخصية</a>
                </div>
            </div>
        `;
    } catch (e) {
        resultDiv.textContent = 'فشل إرسال البلاغ.';
        resultDiv.className = 'alert alert-danger mt-3 text-center';
        resultDiv.classList.remove('d-none');
    }
}
