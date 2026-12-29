# FlagDemo

Android 加固测试 Demo

| Level | 类型 | 工程目录 |
|---|---|---|
| Level 0 | 无壳基线 | `FlagDemoLevel0/` |
| Level 1 | 整体加密壳（Dex 整体加密 + 落地加载） | `FlagDemoLevel1/` |
| Level 2 | 内存加载壳（Native 解密 + direct ByteBuffer） | `FlagDemoLevel2/` |
| Level 3 | 函数抽取壳（明文骨架 Dex + 按类还原） | `FlagDemoLevel3/` |
| Level 4 | 函数抽取壳（Level 2 加密骨架 Dex + 按类还原） | `FlagDemoLevel4/` |
| Level 5 | 函数抽取壳（单类多函数 + 按函数还原 + Native 中间态） | `FlagDemoLevel5/` |
| Level 6 | DEX2C（方法体翻译为 native C，DEX 只保留 native 声明） | `FlagDemoLevel6/` |
| Level 7 | VMP 虚拟化壳（自定义 VM 字节码 + 通用解释器，DEX 只留 native 声明） | `FlagDemoLevel7/` |
| Level 8 | ProGuard/R8 混淆（标识符重命名 + 压缩/优化/内联） | `FlagDemoLevel8/` |
| Level 9 | 自定义字符映射表（LUT）字符串混淆 | `FlagDemoLevel9/` |
