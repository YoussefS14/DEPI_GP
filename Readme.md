# DEPI | Phishing Analysis & Incident Response

مشروع تدريبي بيغطي التحقيق في رسائل التصيّد من أول تحليل الإيميل لحد فرز التنبيه والاستجابة وتوثيق الحالة. المحلّل مكتوب بـ Python وبيشتغل من واجهة سطح المكتب أو من PowerShell.

```text
EML / TXT → Email Analyzer → JSON Report → Wazuh Replay → Alert Triage → Incident Report
```

[التشغيل السريع](#quick-start) · [ربط Wazuh](#wazuh) · [التقارير والعروض](#deliverables) · [هيكل المشروع](#repository)

## المحلّل بيطلع إيه؟

- بيانات المرسل والرد ومسار الرسالة ونتائج SPF وDKIM وDMARC المسجّلة في الـ headers.
- مؤشرات الاشتباه (IOCs) زي الروابط والدومينات وعناوين IP وبصمات المرفقات.
- درجة خطورة وأسبابها، وربط بتقنيات MITRE ATT&CK حسب الأدلة المتاحة.
- تقرير JSON قابل للحفظ وإعادة الإرسال إلى Wazuh. التحليل محلي وبيفحص محتوى الرسالة من غير فتح الروابط أو تشغيل المرفقات.

<a id="quick-start"></a>

## التشغيل السريع على Windows

نفّذ الأوامر من جذر المشروع في PowerShell بعد تثبيت Python.

```powershell
python -m venv venv
& .\venv\Scripts\python.exe -m pip install -r requirements.txt
```

### واجهة سطح المكتب

```powershell
& .\venv\Scripts\python.exe email_analyzer_ui.py
```

اختار ملف `EML` أو `TXT`، وشغّل التحليل، وراجع الـ headers والروابط والمرفقات ونتيجة MITRE من الواجهة. زر **Queue for Wazuh** بيضيف حدث التقرير إلى سجل JSONL بعد نجاح التحليل.

### التشغيل من PowerShell

الأمر ده بيحلّل عينة التصيّد التدريبية ويكتب تقريرها تحت `reports/generated/demo`. الخيار `--unique-output` بيضيف رقم لاسم التقرير عند تكرار التشغيل.

```powershell
& .\venv\Scripts\python.exe main.py email_analyzer/samples/phish_001.eml --output-dir reports/generated/demo --unique-output
```

لو شغّلت `main.py` من غير مسارات إدخال، هيحلّل العينات التدريبية الأربع. ومن غير `--output-dir`، هيطبع التقارير في التيرمنال. لفحص ملف ماكرو محلي مع رسالة واحدة استخدم `--macro-file`، ولتمييز مدخل تدريبي بتحدده بنفسك استخدم `--simulated`.

```powershell
& .\venv\Scripts\python.exe -m pytest -q
```

<a id="wazuh"></a>

## ربط Wazuh

أداة الـ Replay بتحوّل التقرير إلى حدث JSONL. الـ Windows Agent بيتابع السجل، والـ Wazuh Manager بيقيّم الحدث بالقواعد المخصصة `110210–110216`. استخدم **Run ID** المطبوع للبحث عن الدفعة في الـ Dashboard.

الأمر ده بيولّد حدث معاينة من تقرير تدريبي محفوظ، في ملف منفصل عن السجل الافتراضي للـ Agent.

```powershell
& .\venv\Scripts\python.exe tools/replay_wazuh.py reports/week_1/evidence/email/phish_001.eml.json --log-file reports/generated/wazuh-preview.jsonl --print-events
```

خطوات ضبط الـ Agent والـ Manager واختبار القواعد موجودة في [دليل Wazuh](wazuh/README.md).

<a id="deliverables"></a>

## التقارير والعروض

| الأسبوع | شغل المرحلة | التقارير |
| --- | --- | --- |
| 1 · تحليل الإيميل | مراجعة الـ headers والمرفقات والروابط واستخراج مؤشرات الاشتباه | [التقرير](reports/week_1/Week_1_Phishing_Analysis_Report.md) · [الأدلة](reports/week_1/evidence/) |
| 2 · الكشف والفرز | إعادة إرسال الأحداث إلى Wazuh وتحليل التنبيه وتحديد النطاق الأولي | [التقرير](reports/week_2/Week_2_Detection_Triage_and_Scope.md) · [الأدلة](reports/week_2/evidence/) |
| 3 · الاستجابة | تمرين احتواء وتنظيف واسترجاع على صندوق بريد محلي قائم على الملفات | [خطة الاستجابة ونتائج التمرين](reports/week_3/Week_3_Incident_Response_Plan.md) |
| 4 · توثيق الحالة | ربط الأدلة وكتابة التقرير النهائي وسجل الحيازة وتحديث إجراءات الاستجابة | [التقرير النهائي](reports/week_4/Final_IR_Case_Report.md) · [باقي التقارير](reports/week_4/) |

**نسخ التسليم.** [تقارير Word القابلة للتعديل](reports/word/) · [عروض PowerPoint](presentations/)

تمرين الأسبوع الثالث بيعتمد على عينة الحالة المحلية `samples/phishing/sample-4091.eml`. نتائج التشغيل السابقة موثّقة في خطة الاستجابة. إثبات تنفيذ مرفق على جهاز يتطلب أدلة من سجلات الجهاز.

<a id="repository"></a>

## هيكل المشروع

| المسار | المحتوى |
| --- | --- |
| [`email_analyzer_ui.py`](email_analyzer_ui.py) و[`main.py`](main.py) | تشغيل الواجهة وتشغيل التحليل من PowerShell |
| [`email_analyzer/`](email_analyzer/) | كود التحليل ورسائل التدريب والاختبارات |
| [`assets/`](assets/) | شعار الواجهة |
| [`tools/`](tools/) | أدوات Wazuh Replay وتمرين الاستجابة المحلي |
| [`wazuh/`](wazuh/) | إعداد الـ Agent وقواعد الكشف وأحداث الاختبار |
| [`reports/`](reports/) | تقارير الأسابيع والأدلة المحفوظة ونسخ Word |
| [`presentations/`](presentations/) | عروض الفريق بصيغة PowerPoint |

`samples/` في جذر المشروع للعينات المحلية. تقارير التشغيل وسجل الـ Replay الافتراضي `wazuh-events.jsonl` بيتحفظوا تحت `reports/generated/`. المجلدين مستبعدين من Git.
