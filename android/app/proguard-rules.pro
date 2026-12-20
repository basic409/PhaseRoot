# Keep PhaseRoot Manager data models and bridge classes readable in stacktraces
-keepattributes SourceFile,LineNumberTable
-keep class com.phaseroot.manager.data.model.** { *; }
-keep class com.phaseroot.manager.data.bridge.NativeKernelBridge { native <methods>; }

# Compile-only annotations referenced by androidx.security:security-crypto (Tink)
-dontwarn com.google.errorprone.annotations.**
-dontwarn javax.annotation.**
