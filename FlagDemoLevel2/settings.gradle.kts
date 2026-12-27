// 插件仓库：Android Gradle Plugin 发布在 google()，其他插件在 gradlePluginPortal()
pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

// 依赖仓库：只允许在 settings 中统一声明，禁止各模块自行添加
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
    }
}

rootProject.name = "FlagDemoLevel2"
// 仅包含原应用模块 app；壳由 shell/ 源码经 pack.py 编译并打包
include(":app")
