-keep class org.torproject.jni.TorService {
    *;
}
-keep class com.uacspoofer.mobile.engine.tor.HevSocks5Tunnel {
    *;
}

# -repackageclasses 'a.b.c'
-allowaccessmodification
-overloadaggressively

# Preserve native JNI methods
-keepclasseswithmembernames class * {
    native <methods>;
}

# Preserve Android Services and VpnService
-keep public class * extends android.app.Service
-keep public class * extends android.net.VpnService

# Keep Go / native core / tun2socks / v2ray packages if used
-keep class go.** { *; }
-keep class libv2ray.** { *; }
-keep class tun2socks.** { *; }
-keep class androidx.core.** { *; }
-dontwarn go.**
-dontwarn libv2ray.**
-dontwarn tun2socks.**

# Keep entire internal application classes, methods, and fields
-keep class com.uacspoofer.mobile.** { *; }
-keepclassmembers class com.uacspoofer.mobile.** { *; }

# Preserve annotations and type signatures for serialization/reflection
-keepattributes *Annotation*,Signature,InnerClasses,EnclosingMethod

# Keep JSON serialization models (Gson, Moshi, Kotlinx)
-keepclassmembers class * {
    @com.google.gson.annotations.SerializedName <fields>;
}

# Keep Parcelable and Serializable implementations
-keep class * implements android.os.Parcelable {
    public static final android.os.Parcelable$Creator *;
}
-keepnames class * implements java.io.Serializable
-keepclassmembers class * implements java.io.Serializable {
    static final long serialVersionUID;
    private static final java.io.ObjectStreamField[] serialPersistentFields;
    !static !transient <fields>;
    private void writeObject(java.io.ObjectOutputStream);
    private void readObject(java.io.ObjectInputStream);
    java.lang.Object writeReplace();
    java.lang.Object readResolve();
}

# --- SCD-COR: Foxy transport (netty H2, conscrypt, bouncycastle, okhttp) uses reflection/JNI ---
-keep class io.netty.** { *; }
-dontwarn io.netty.**
-keep class org.conscrypt.** { *; }
-dontwarn org.conscrypt.**
-keep class org.bouncycastle.** { *; }
-dontwarn org.bouncycastle.**
-keep class okhttp3.** { *; }
-keep class okio.** { *; }
-dontwarn okhttp3.**
-dontwarn okio.**
-keep class androidx.security.crypto.** { *; }
-keep class com.google.crypto.tink.** { *; }
-dontwarn com.google.errorprone.annotations.**
-dontwarn javax.annotation.**
-dontwarn org.apache.log4j.**
-dontwarn org.apache.logging.log4j.**
-dontwarn org.slf4j.**
-dontwarn reactor.blockhound.**
-dontwarn sun.security.**
-dontwarn com.jcraft.jzlib.**
-dontwarn com.ning.compress.**
-dontwarn com.github.luben.zstd.**
-dontwarn lzma.sdk.**
-dontwarn net.jpountz.**
-dontwarn org.eclipse.jetty.**
-dontwarn io.netty.internal.tcnative.**
-dontwarn com.google.api.client.**
-dontwarn org.joda.time.**
