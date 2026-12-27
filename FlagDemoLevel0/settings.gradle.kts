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

rootProject.name = "FlagDemoLevel0"
// 包含唯一的应用模块 app（源码与构建脚本位于 app/）
include(":app")
