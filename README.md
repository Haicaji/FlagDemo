# FlagDemo

Android 加固测试 Demo

| Level | 类型 | 工程目录 |
|---|---|---|---|
| Level 0 | 无壳基线 | `FlagDemoLevel0/` |
| Level 1 | 整体加密壳 | `FlagDemoLevel1/` |
| Level 2 | 内存加载壳（Native 解密 + direct ByteBuffer） | `FlagDemoLevel2/` |
| Level 3 | 函数抽取壳（骨架 Dex + 按类还原） | `FlagDemoLevel3/` |
| Level 4 | 按函数抽取壳（单类多函数 + 按函数还原 + Native 中间态） | `FlagDemoLevel4/` |
