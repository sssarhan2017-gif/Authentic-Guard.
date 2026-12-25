package com.authenticguard.app;

import android.app.Activity;
import android.content.Intent;
import android.graphics.Color;
import android.graphics.Typeface;
import android.os.Bundle;
import android.view.Gravity;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;

import com.authenticguard.app.security.DocumentVerificationService;
import com.authenticguard.app.security.SignedDocumentEnvelope;
import com.google.zxing.integration.android.IntentIntegrator;
import com.google.zxing.integration.android.IntentResult;

public class MainActivity extends Activity {
    private TextView status;
    private EditText scannedPayload;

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
        input.setPadding(dp(14), dp(10), dp(14), dp(10));
        return input;
    }

    @Override
    public void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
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
                ViewGroup.LayoutParams.MATCH_PARENT, dp(110));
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
        LinearLayout.LayoutParams statusParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(86));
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

        TextView note = text("ملاحظة: لا يُعلن المستند أصليًا إلا بعد مطابقة توقيعه بمفتاح جهة إصدار موثوق.", 12, muted, false);
        LinearLayout.LayoutParams noteParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(72));
        noteParams.topMargin = dp(12);
        page.addView(note, noteParams);

        page.addView(text("نسخة تطويرية 0.2.0", 12, muted, false),
                new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(42)));
        setContentView(page);
    }

    private void inspectEnvelope() {
        String value = scannedPayload.getText().toString().trim();
        if (value.isEmpty()) {
            showStatus("امسح رمز QR أو أدخل بيانات المستند أولاً", Color.rgb(166, 75, 45));
            return;
        }
        try {
            SignedDocumentEnvelope envelope = SignedDocumentEnvelope.parse(value);
            DocumentVerificationService service = new DocumentVerificationService(
                    keyId -> null /* No issuer keys are provisioned in this build. */);
            DocumentVerificationService.Result result = service.verify(value);
            if (result == DocumentVerificationService.Result.UNKNOWN_ISSUER_KEY) {
                showStatus("صيغة المستند سليمة، لكن جهة الإصدار غير موثوقة بعد. لا يمكن تأكيد الأصالة.", Color.rgb(166, 105, 25));
            } else if (result == DocumentVerificationService.Result.VALID_SIGNATURE) {
                showStatus("التوقيع صحيح.", Color.rgb(35, 120, 70));
            } else {
                showStatus("تعذر التحقق: " + result.name(), Color.rgb(166, 75, 45));
            }
        } catch (IllegalArgumentException exception) {
            showStatus("رمز غير صالح أو بصيغة غير مدعومة.", Color.rgb(166, 75, 45));
        }
    }

    private void showStatus(String message, int color) {
        status.setText(message);
        status.setTextColor(color);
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
