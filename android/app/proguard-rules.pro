# Flutter & App
-keep class io.flutter.app.** { *; }
-keep class io.flutter.plugin.** { *; }
-keep class io.flutter.util.** { *; }
-keep class io.flutter.view.** { *; }
-keep class io.flutter.** { *; }
-keep class io.flutter.plugins.** { *; }
-keep class com.example.flutter_application_2.** { *; }

# WebRTC (JNI reflection)
-keep class org.webrtc.** { *; }
-dontwarn org.webrtc.**

# ML Kit Barcode / Mobile Scanner
-keep class com.google.mlkit.** { *; }
-keep class com.google.android.gms.** { *; }
-dontwarn com.google.mlkit.**
-dontwarn com.google.android.gms.**

# Flutter Secure Storage / Tink / Crypto
-keep class com.it_nomads.fluttersecurestorage.** { *; }
-dontwarn com.google.errorprone.annotations.**
-dontwarn javax.annotation.**

# Flutter optional Play Store deferred components (not used)
-dontwarn com.google.android.play.core.**
