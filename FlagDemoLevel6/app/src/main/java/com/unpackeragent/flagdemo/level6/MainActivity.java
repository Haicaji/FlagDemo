package com.unpackeragent.flagdemo.level6;

import android.app.Activity;
import android.os.Bundle;
import android.text.TextUtils;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.TextView;

/**
 * 应用入口：展示输入界面，提交后调用 {@link FlagValidator} 在本地校验 Flag 并显示结果。
 * 与 Level 0 相同的单步校验界面，区别是受保护方法的实现由 DEX2C 转成了 native 代码。
 */
public class MainActivity extends Activity {
    private EditText flagInput;
    private TextView resultView;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        flagInput = findViewById(R.id.flag_input);
        resultView = findViewById(R.id.result_view);
        Button submitButton = findViewById(R.id.submit_button);

        submitButton.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                submitFlag();
            }
        });
    }

    // 读取输入并交给 FlagValidator 校验，根据结果更新提示文本和颜色
    private void submitFlag() {
        String input = flagInput.getText().toString().trim();
        if (TextUtils.isEmpty(input)) {
            showResult(R.string.result_empty, false);
            return;
        }
        boolean success;
        try {
            success = FlagValidator.isValid(input);
        } catch (RuntimeException | LinkageError e) {
            showResult(R.string.result_error, false);
            return;
        }
        showResult(success ? R.string.result_correct : R.string.result_wrong, success);
    }

    // 统一设置结果文本（字符串资源 id）和文字颜色
    private void showResult(int textRes, boolean success) {
        resultView.setText(textRes);
        resultView.setTextColor(getColor(success ? android.R.color.holo_green_dark
                : android.R.color.holo_red_dark));
    }
}
