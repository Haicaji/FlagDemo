package com.unpackeragent.flagdemo.level5;

import android.app.Activity;
import android.os.Bundle;
import android.text.TextUtils;
import android.util.Log;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.TextView;

import java.util.Arrays;

/**
 * 应用入口：两步校验界面（Level 5 按函数抽取壳）。
 * 第一步通过壳 StepRuntime 按函数调用 CryptoSteps.digest()，摘要保存在 Native 层；
 * 第二步取出 Native 摘要，按函数调用 CryptoSteps.encrypt(digest) 计算 Flag 并比对。
 * 两次点击分别只还原 digest / encrypt 各自的方法体（同一类的另一个方法仍是空桩）。
 */
public class MainActivity extends Activity {
    private static final String TAG = "FlagDemoLevel5";
    // 以字符串常量保存类/函数名，MainActivity 字节码不直接引用受保护类
    private static final String CRYPTO_CLASS = "com.unpackeragent.flagdemo.level5.CryptoSteps";
    private static final String DIGEST_METHOD = "digest";
    private static final String ENCRYPT_METHOD = "encrypt";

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

    // 第一步：按函数加载并调用 CryptoSteps.digest()，摘要存 Native 层后清零 Java 临时数组
    private void runDigestStep() {
        try {
            byte[] digest = (byte[]) StepState.invokeStep(
                    CRYPTO_CLASS, DIGEST_METHOD, new Class<?>[0], new Object[0]);
            StepState.storeIntermediate(digest);
            Arrays.fill(digest, (byte) 0);
            resultView.setText("");
            statusView.setText(R.string.status_step1_done);
        } catch (ReflectiveOperationException | RuntimeException | LinkageError e) {
            Log.e(TAG, "Digest step failed", e);
            statusView.setText(R.string.status_error);
        }
    }

    // 第二步：从 Native 层取摘要，按函数加载并调用 CryptoSteps.encrypt(digest) 校验 Flag
    private void runAesStep() {
        String input = flagInput.getText().toString().trim();
        if (TextUtils.isEmpty(input)) {
            resultView.setText(R.string.result_empty);
            resultView.setTextColor(getColor(android.R.color.holo_red_dark));
            return;
        }
        byte[] digest;
        try {
            digest = StepState.takeIntermediate();
        } catch (ReflectiveOperationException | RuntimeException | LinkageError e) {
            Log.e(TAG, "Failed to take intermediate digest", e);
            statusView.setText(R.string.status_error);
            return;
        }
        if (digest == null) {
            statusView.setText(R.string.status_need_step1);
            return;
        }
        try {
            String encoded = (String) StepState.invokeStep(
                    CRYPTO_CLASS, ENCRYPT_METHOD,
                    new Class<?>[]{byte[].class}, new Object[]{digest});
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
