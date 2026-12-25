package com.authenticguard.app;

import android.app.Activity;
import android.graphics.Color;
import android.graphics.Typeface;
import android.os.Bundle;
import android.view.Gravity;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;

public class MainActivity extends Activity {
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
        input.setTextSize(16);
        input.setSingleLine(true);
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
        page.setPadding(dp(24), dp(28), dp(24), dp(24));
        page.setBackgroundColor(Color.rgb(247, 249, 252));
        page.setLayoutDirection(android.view.View.LAYOUT_DIRECTION_RTL);

        TextView brand = text("AUTHENTIC GUARD", 14, blue, true);
        page.addView(brand, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(42)));

        TextView title = text("حماية الثقة تبدأ من هنا", 25, navy, true);
        page.addView(title, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(64)));

        TextView intro = text("منصة مستقلة للتحقق من أصالة المستندات والمنتجات", 15, muted, false);
        page.addView(intro, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(58)));

        TextView section = text("التحقق من مستند", 19, ink, true);
        section.setGravity(Gravity.RIGHT | Gravity.CENTER_VERTICAL);
        page.addView(section, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(58)));

        EditText reference = field("رقم المستند");
        page.addView(reference, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(58)));

        EditText secret = field("رمز التحقق السري");
        LinearLayout.LayoutParams secretParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(58));
        secretParams.topMargin = dp(12);
        page.addView(secret, secretParams);

        Button verify = new Button(this);
        verify.setText("تحقق من الأصالة");
        verify.setTextSize(16);
        verify.setAllCaps(false);
        LinearLayout.LayoutParams buttonParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(58));
        buttonParams.topMargin = dp(18);
        page.addView(verify, buttonParams);

        TextView status = text("جاهز لإدخال بيانات المستند", 14, muted, false);
        status.setBackgroundColor(Color.rgb(232, 238, 245));
        LinearLayout.LayoutParams statusParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(66));
        statusParams.topMargin = dp(18);
        page.addView(status, statusParams);

        verify.setOnClickListener(v -> {
            if (reference.getText().toString().trim().isEmpty()
                    || secret.getText().toString().trim().isEmpty()) {
                status.setText("أدخل رقم المستند ورمز التحقق أولاً");
                status.setTextColor(Color.rgb(166, 75, 45));
            } else {
                status.setText("لم يُفعّل التحقق الآمن بعد. هذه نسخة تأسيسية للاختبار فقط.");
                status.setTextColor(Color.rgb(166, 75, 45));
            }
        });

        TextView footer = text("نسخة تأسيسية 0.1.3", 12, muted, false);
        LinearLayout.LayoutParams footerParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(52));
        footerParams.topMargin = dp(20);
        page.addView(footer, footerParams);

        setContentView(page);
    }
}
