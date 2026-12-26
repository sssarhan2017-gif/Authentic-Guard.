package com.authenticguard.app;

import android.app.Activity;
import android.content.Intent;
import android.graphics.Color;
import android.graphics.Typeface;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.util.Base64;
import android.view.Gravity;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import com.authenticguard.app.security.CentralStatusClient;
import com.authenticguard.app.security.DocumentVerificationService;
import com.authenticguard.app.security.LocalScanHistory;
import com.authenticguard.app.security.TrustedIssuerKeyRegistry;
import com.authenticguard.app.security.SignedDocumentEnvelope;
import com.google.zxing.integration.android.IntentIntegrator;
import com.google.zxing.integration.android.IntentResult;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class MainActivity extends Activity {
    private TextView status;
    private EditText scannedPayload;
    private LocalScanHistory scanHistory;
    private TrustedIssuerKeyRegistry trustedIssuerRegistry;
    private final ExecutorService centralExecutor = Executors.newSingleThreadExecutor();
    private final Handler mainHandler = new Handler(Looper.getMainLooper());

    private int dp(float value) {
        return (int) (value * getResources().getDisplayMetrics().density + 0.5f);
    }

    private TextView text(String value, int size, int color, boolean bold) {
        TextView view = new TextView(this);
        view.setText(value);
        view.setTextSize(size);
        view.setTextColor(color);
        view.setGravity(Gravity.CENTER);
        if (bold) view.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        view.setPadding(dp(8), dp(8), dp(8), dp(8));
        return view;
    }

    private EditText field(String hint) {
        EditText input = new EditText(this);
        input.setHint(hint);
        input.setTextSize(14);
        input.setMinLines(3);
        input.setGravity(Gravity.TOP | Gravity.RIGHT);
        input.setPadding(dp(14), dp(10), dp(14), dp(10));
        return input;
    }

    @Override
    public void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        scanHistory = new LocalScanHistory(this);
        trustedIssuerRegistry = TrustedIssuerKeyRegistry.empty();

        int navy = Color.rgb(19, 39, 67);
        int blue = Color.rgb(31, 91, 150);
        int ink = Color.rgb(42, 53, 66);
        int muted = Color.rgb(105, 117, 130);

        LinearLayout page = new LinearLayout(this);
        page.setOrientation(LinearLayout.VERTICAL);
        page.setGravity(Gravity.CENTER_HORIZONTAL);
        page.setPadding(dp(24), dp(24), dp(24), dp(20));
        page.setBackgroundColor(Color.rgb(247, 249, 252));
        page.setLayoutDirection(android.view.View.LAYOUT_DIRECTION_RTL);

        page.addView(text("AUTHENTIC GUARD", 14, blue, true),
                new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(40)));
        page.addView(text("حماية الثقة تبدأ من هنا", 24, navy, true),
                new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(58)));
        page.addView(text("منصة مستقلة للتحقق من أصالة المستندات والمنتجات", 14, muted, false),
                new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(54)));

        TextView section = text("مسح رمز المستند والتحقق منه", 18, ink, true);
        section.setGravity(Gravity.RIGHT | Gravity.CENTER_VERTICAL);
        page.addView(section, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(52)));

        Button scan = new Button(this);
        scan.setText("مسح رمز QR بالكاميرا");
        scan.setAllCaps(false);
        page.addView(scan, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(56)));

        scannedPayload = field("أو الصق بيانات QR هنا");
        LinearLayout.LayoutParams payloadParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(118));
        payloadParams.topMargin = dp(12);
        page.addView(scannedPayload, payloadParams);

        Button verify = new Button(this);
        verify.setText("تحليل المستند والتحقق");
        verify.setAllCaps(false);
        LinearLayout.LayoutParams verifyParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(56));
        verifyParams.topMargin = dp(10);
        page.addView(verify, verifyParams);

        status = text("جاهز لمسح رمز QR أو إدخال بياناته", 14, muted, false);
        status.setBackgroundColor(Color.rgb(232, 238, 245));
        status.setMinHeight(dp(120));
        LinearLayout.LayoutParams statusParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        statusParams.topMargin = dp(16);
        page.addView(status, statusParams);

        scan.setOnClickListener(v -> {
            IntentIntegrator integrator = new IntentIntegrator(this);
            integrator.setDesiredBarcodeFormats(IntentIntegrator.QR_CODE);
            integrator.setPrompt("وجّه الكاميرا نحو رمز المستند");
            integrator.setBeepEnabled(false);
            integrator.setOrientationLocked(false);
            integrator.setCaptureActivity(com.journeyapps.barcodescanner.CaptureActivity.class);
            integrator.initiateScan();
        });

        verify.setOnClickListener(v -> inspectEnvelope());

        TextView note = text(
                "تنبيه: الفحص المحلي لا يثبت أن المستند لم يُستخدم في جهاز آخر. ولا تُثبت الأصالة إلا بمفتاح جهة إصدار موثوق.",
                12, muted, false);
        note.setMinHeight(dp(76));
        page.addView(note, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        page.addView(text("نسخة تطويرية 0.3.0", 12, muted, false),
                new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(42)));

        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        scroll.addView(page);
        setContentView(scroll);
    }

    private void inspectEnvelope() {
        String value = scannedPayload.getText().toString().trim();
        if (value.isEmpty()) {
            showStatus("امسح رمز QR أو أدخل بيانات المستند أولاً", Color.rgb(166, 75, 45));
            return;
        }

        final SignedDocumentEnvelope envelope;
        try {
            envelope = SignedDocumentEnvelope.parse(value);
        } catch (IllegalArgumentException exception) {
            showStatus("رمز غير صالح أو بصيغة غير مدعومة. لم يتم تسجيله كمستند قابل للتحقق.",
                    Color.rgb(166, 75, 45));
            return;
        }

        DocumentVerificationService service = new DocumentVerificationService(trustedIssuerRegistry);
        DocumentVerificationService.Result result = service.verify(value);

        StringBuilder message = new StringBuilder();
        message.append("رقم المستند: ").append(envelope.getDocumentId()).append('\n');
        message.append("جهة/مفتاح الإصدار: ").append(envelope.getKeyId()).append('\n');
        message.append("القيمة بوحداتها الصغرى: ").append(envelope.getAmountMinorUnits())
                .append(' ').append(envelope.getCurrency()).append('\n');

        int resultColor;
        if (result == DocumentVerificationService.Result.UNKNOWN_ISSUER_KEY) {
            message.append("النتيجة: جهة الإصدار غير موجودة في قائمة الثقة. الأصالة غير مؤكدة.");
            message.append("\nلم يُسجل المستند في سجل المستندات الموثقة.");
            resultColor = Color.rgb(166, 105, 25);
        } else if (result == DocumentVerificationService.Result.VALID_SIGNATURE) {
            message.append("النتيجة: التوقيع صحيح.");
            String issuerId = trustedIssuerRegistry.findTrustedIssuerId(envelope.getKeyId());
            if (issuerId == null) {
                message.append("\nتعذر ربط مفتاح التوقيع بهوية جهة موثوقة؛ لم يُسجل المستند.");
                resultColor = Color.rgb(166, 105, 25);
            } else {
                LocalScanHistory.ScanRecord record = scanHistory.record(
                        issuerId, envelope.getKeyId(), envelope.getDocumentId());
                if (!record.isSaved()) {
                    message.append("\nتعذر حفظ سجل المستند الموثق محليًا؛ تحقق من مساحة الجهاز.");
                    resultColor = Color.rgb(166, 105, 25);
                } else if (record.getPreviousCount() > 0) {
                    message.append("\nتنبيه: سبق التحقق من هذا المستند على هذا الجهاز ")
                            .append(record.getPreviousCount()).append(" مرة. هذا لا يكشف استخدامه على أجهزة أخرى.");
                    resultColor = Color.rgb(166, 105, 25);
                } else {
                    message.append("\nتم حفظ أول تحقق صحيح لهذا المستند على هذا الجهاز.");
                    resultColor = Color.rgb(35, 120, 70);
                }
                checkCentralStatus(issuerId, envelope, message.toString(), resultColor);
                return;
            }
        } else if (result == DocumentVerificationService.Result.INVALID_SIGNATURE) {
            message.append("النتيجة: التوقيع غير صحيح؛ قد تكون البيانات عُدّلت.");
            message.append("\nلم يُسجل المستند في سجل المستندات الموثقة.");
            resultColor = Color.rgb(166, 75, 45);
        } else {
            message.append("النتيجة: تعذر التحقق (").append(result.name()).append(").");
            message.append("\nلم يُسجل المستند في سجل المستندات الموثقة.");
            resultColor = Color.rgb(166, 75, 45);
        }

        showStatus(message.toString(), resultColor);
    }

    private void checkCentralStatus(String issuerId, SignedDocumentEnvelope envelope,
            String localMessage, int localColor) {
        String endpoint = BuildConfig.STATUS_SERVICE_URL;
        String serviceKeyId = BuildConfig.STATUS_SERVICE_KEY_ID;
        String encodedPublicKey = BuildConfig.STATUS_SERVICE_PUBLIC_KEY_B64;
        if (endpoint.isEmpty() || serviceKeyId.isEmpty() || encodedPublicKey.isEmpty()) {
            showStatus(localMessage
                    + "\nحالة الاستخدام المركزية: غير مهيأة. لا يمكن الجزم بأن المستند لم يُصرف على جهاز آخر.",
                    Color.rgb(166, 105, 25));
            return;
        }

        final CentralStatusClient client;
        try {
            byte[] publicKey = Base64.decode(encodedPublicKey, Base64.DEFAULT);
            client = new CentralStatusClient(endpoint, serviceKeyId, publicKey);
        } catch (RuntimeException exception) {
            showStatus(localMessage
                    + "\nحالة الاستخدام المركزية: إعدادات التحقق غير صالحة؛ لم يتم اعتماد الحالة.",
                    Color.rgb(166, 75, 45));
            return;
        }

        showStatus(localMessage + "\nجارٍ التحقق من حالة المستند لدى الخدمة المركزية...",
                Color.rgb(31, 91, 150));
        centralExecutor.execute(() -> {
            try {
                CentralStatusClient.Result central = client.check(issuerId, envelope);
                String centralMessage;
                int color;
                switch (central.getStatus()) {
                    case "ISSUED":
                        centralMessage = "الحالة المركزية: المستند مسجل ولم يظهر أنه صُرف حتى وقت الفحص "
                                + central.getCheckedAt() + ".";
                        color = Color.rgb(35, 120, 70);
                        break;
                    case "REDEEMED":
                        centralMessage = "الحالة المركزية: هذا المستند سبق صرفه؛ لا تعتمد عملية صرف جديدة.";
                        color = Color.rgb(166, 75, 45);
                        break;
                    case "REVOKED":
                        centralMessage = "الحالة المركزية: هذا المستند ملغى؛ ارفضه.";
                        color = Color.rgb(166, 75, 45);
                        break;
                    case "CONFLICT":
                        centralMessage = "الحالة المركزية: تعارض في بصمة المستند؛ قد تكون بياناته مختلفة عن المسجل.";
                        color = Color.rgb(166, 75, 45);
                        break;
                    case "UNKNOWN":
                    default:
                        centralMessage = "الحالة المركزية: المستند غير مسجل لدى الخدمة؛ لا يمكن اعتماد حالة الصرف.";
                        color = Color.rgb(166, 105, 25);
                        break;
                }
                final String resultMessage = localMessage + "\n" + centralMessage;
                final int resultColor = color;
                mainHandler.post(() -> {
                    if (!isFinishing() && !isDestroyed()) showStatus(resultMessage, resultColor);
                });
            } catch (Exception exception) {
                mainHandler.post(() -> {
                    if (!isFinishing() && !isDestroyed()) {
                        showStatus(localMessage
                                + "\nتعذر الحصول على حالة مركزية موثوقة. التوقيع المحلي وحده لا يثبت عدم الصرف أو الإلغاء.",
                                Color.rgb(166, 105, 25));
                    }
                });
            }
        });
    }

    private void showStatus(String message, int color) {
        status.setText(message);
        status.setTextColor(color);
    }

    @Override
    protected void onDestroy() {
        centralExecutor.shutdownNow();
        super.onDestroy();
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        IntentResult result = IntentIntegrator.parseActivityResult(requestCode, resultCode, data);
        if (result != null) {
            if (result.getContents() == null) {
                showStatus("تم إلغاء المسح.", Color.rgb(105, 117, 130));
            } else {
                scannedPayload.setText(result.getContents());
                inspectEnvelope();
            }
            return;
        }
        super.onActivityResult(requestCode, resultCode, data);
    }
}
