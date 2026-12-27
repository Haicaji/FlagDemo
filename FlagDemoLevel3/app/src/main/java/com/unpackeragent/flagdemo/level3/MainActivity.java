package com.unpackeragent.flagdemo.level3;

import android.app.Activity;
import android.os.Bundle;
import android.text.TextUtils;
import android.util.Log;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.TextView;

import java.lang.reflect.Method;
import java.util.Arrays;

/**
 * 应用入口：两步校验界面。
 * 第一步（按钮一）经壳 StepRuntime 按类加载 {@link DigestStep} 计算 SHA-256 摘要并暂存在 Java 层；
 * 第二步（按钮二）经壳 StepRuntime 按类加载 {@link AesStep}，用摘要计算 Flag 并与输入比对。
 * 两次点击才会依次触发两个受保护类的按类还原，避免两个方法同时出现在内存中。
 */
public class MainActivity extends Activity {
    private static final String TAG = "FlagDemoLevel3";
    // 以字符串常量形式保存类名，MainActivity 字节码不直接引用这两个类，避免提前触发类加载
    private static final String DIGEST_STEP_CLASS = "com.unpackeragent.flagdemo.level3.DigestStep";
    private static final String AES_STEP_CLASS = "com.unpackeragent.flagdemo.level3.AesStep";

    private EditText flagInput;
    private TextView statusView;
    private TextView resultView;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        // 加载 res/layout/activity_main.xml 对应的界面布局
        setContentView(R.layout.activity_main);

        flagInput = findViewById(R.id.flag_input);
        statusView = findViewById(R.id.status_view);
        resultView = findViewById(R.id.result_view);
        Button step1Button = findViewById(R.id.step1_button);
        Button step2Button = findViewById(R.id.step2_button);

        step1Button.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                runDigestStep();
            }
        });
        step2Button.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                runAesStep();
            }
        });
    }

    // 第一步：按类加载 DigestStep（壳还原该类方法体），计算摘要后存入 Java 层
    private void runDigestStep() {
        try {
            Class<?> stepClass = StepState.loadStepClass(DIGEST_STEP_CLASS);
            Method run = stepClass.getMethod("run");
            byte[] digest = (byte[]) run.invoke(null);
            StepState.store(digest);
            resultView.setText("");
            statusView.setText(R.string.status_step1_done);
        } catch (ReflectiveOperationException | RuntimeException | LinkageError e) {
            Log.e(TAG, "Digest step failed", e);
            statusView.setText(R.string.status_error);
        }
    }

    // 第二步：按类加载 AesStep（壳还原该类方法体），用摘要计算 Flag 并校验
    private void runAesStep() {
        String input = flagInput.getText().toString().trim();
        if (TextUtils.isEmpty(input)) {
            resultView.setText(R.string.result_empty);
            resultView.setTextColor(getColor(android.R.color.holo_red_dark));
            return;
        }
        byte[] digest = StepState.consume();
        if (digest == null) {
            statusView.setText(R.string.status_need_step1);
            return;
        }
        try {
            Class<?> stepClass = StepState.loadStepClass(AES_STEP_CLASS);
            Method run = stepClass.getMethod("run", byte[].class);
            String encoded = (String) run.invoke(null, digest);
            boolean success = ("flag{" + encoded + "}").equals(input);
            statusView.setText("");
            resultView.setText(success ? R.string.result_correct : R.string.result_wrong);
            resultView.setTextColor(getColor(success
                    ? android.R.color.holo_green_dark
                    : android.R.color.holo_red_dark));
        } catch (ReflectiveOperationException | RuntimeException | LinkageError e) {
            Log.e(TAG, "AES step failed", e);
            statusView.setText(R.string.status_error);
        } finally {
            Arrays.fill(digest, (byte) 0);
        }
    }
}
