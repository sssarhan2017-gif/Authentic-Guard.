# إعداد توقيع Authentic Guard على Windows

هذا الإجراء ينشئ مفتاح توقيع Release محليًا على كمبيوتر المالك. لا ترسل ملف المفتاح أو كلمة المرور إلى المحادثة ولا ترفعهما إلى Git.

## المتطلبات
- Windows 10 أو 11.
- JDK 17 أو أحدث مثبت، بحيث يعمل الأمران `keytool` و `java` من PowerShell.
- حساب مالك المستودع وصلاحية إضافة GitHub Actions secrets.

افتح PowerShell داخل مجلد المشروع، ثم تحقق:

```powershell
keytool -help
java -version
```

## إنشاء المفتاح باستخدام سكربت Windows الجاهز

يوجد سكربت PowerShell داخل المشروع باسم `scripts/create_release_keystore.ps1`. بعد تنزيل المشروع إلى كمبيوترك، افتح PowerShell في مجلد المشروع وشغّله بهذا الأمر:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\scripts\create_release_keystore.ps1
```

هذا التغيير في سياسة التنفيذ مؤقت لنافذة PowerShell الحالية فقط. يطلب السكربت كلمة المرور بشكل مخفي، ويتحقق من تطابقها، ويرفض الكتابة فوق ملف مفتاح موجود، ثم يتحقق من المفتاح ومن سلامة ملف Base64. لا ترسل أيًا من الملفين أو كلمة المرور في المحادثة.

## إنشاء المفتاح مرة واحدة

نفّذ:

```powershell
keytool -genkeypair -v -keystore .\authentic-guard-release.jks -storetype JKS -alias authentic-guard-release -keyalg RSA -keysize 3072 -sigalg SHA256withRSA -validity 10000 -dname "CN=Authentic Guard Release, OU=Application Signing, O=Authentic Guard, C=YE"
```

سيطلب منك keytool كلمة مرور مخزن المفاتيح ثم تأكيدها، ثم بيانات إضافية. استخدم كلمة مرور قوية لا تقل عن 12 محرفًا واحفظها في مدير كلمات مرور موثوق. عند طلب كلمة مرور المفتاح، استخدم **نفس كلمة المرور**. لا تكتب كلمة المرور داخل الأمر أو في ملف نصي.

## إنشاء قيمة Base64

بعد نجاح إنشاء الملف، نفّذ في PowerShell من نفس المجلد:

```powershell
[Convert]::ToBase64String([IO.File]::ReadAllBytes((Resolve-Path .\authentic-guard-release.jks))) | Set-Content -NoNewline .\authentic-guard-release.jks.base64
```

تأكد من وجود الملفين، واحتفظ بنسخة احتياطية مشفرة من ملف JKS في مكان منفصل وآمن. لا تضع أيًا منهما داخل Git. قواعد `.gitignore` في المشروع تتجاهل امتدادات keystore وjks وbase64، لكن تحقق دائمًا من حالة Git قبل أي commit.

## إضافة أسرار GitHub

في المستودع افتح **Settings → Secrets and variables → Actions → New repository secret**، وأنشئ الأسرار التالية واحدًا تلو الآخر:

| اسم السر | القيمة |
|---|---|
| `ANDROID_KEYSTORE_BASE64` | المحتوى الكامل لملف `authentic-guard-release.jks.base64` |
| `ANDROID_KEYSTORE_PASSWORD` | كلمة مرور مخزن المفاتيح |
| `ANDROID_KEY_ALIAS` | `authentic-guard-release` |
| `ANDROID_KEY_PASSWORD` | كلمة مرور المفتاح (نفس كلمة المرور أعلاه) |

لا ترسل قيم الأسرار لي ولا تضعها في Issues أو Pull Requests أو ملفات المشروع.

## تشغيل البناء والتحقق

بعد إضافة الأسرار، افتح **Actions → Android APK → Run workflow** واختر الفرع `feature/central-status-ui` إذا كان متاحًا. افحص سجل التشغيل: يجب أن ينجح إعداد توقيع Release، ثم بناء Release، ثم فحص محاذاة APK وتوقيعه. إذا تخطى البناء خطوة Release فهذا يعني أن أحد الأسرار غير موجود أو لم يصل إلى سير العمل.

## تحذيرات مهمة

- أنشئ المفتاح مرة واحدة فقط. لا تعِد إنشاءه لكل إصدار؛ يجب أن تبقى هوية التوقيع ثابتة حتى يتمكن Android من تحديث التطبيق.
- فقدان ملف JKS أو كلمة مروره قد يمنع تحديث التطبيقات الموقعة به.
- لا يضمن نجاح توقيع Release وحده حل مشكلة التثبيت على هاتف بعينه؛ يجب اختبار APK الناتج على الهاتف الفعلي.
- نجاح هذا الإجراء لا يعني أن خدمة التحقق المركزية منشورة أو أن مفاتيح جهات الإصدار قد أُعدّت.
