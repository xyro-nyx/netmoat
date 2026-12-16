# Add project specific ProGuard rules here.
# By default, the flags in this file are appended to flags specified
# in /home/marcel/Android/Sdk/tools/proguard/proguard-android.txt
# You can edit the include path and order by changing the proguardFiles
# directive in build.gradle.
#
# For more details, see
#   http://developer.android.com/guide/developing/tools/proguard.html

# Add any project specific keep options here:

# If your project uses WebView with JS, uncomment the following
# and specify the fully qualified class name to the JavaScript interface
# class:
#-keepclassmembers class fqcn.of.javascript.interface.for.webview {
#   public *;
#}

#Line numbers
-renamesourcefileattribute SourceFile
-keepattributes SourceFile,LineNumberTable

#NetGuard - license protection
-keepnames class eu.faircode.netguard.License { *; }
-keepnames class eu.faircode.netguard.License$Tier { *; }
-keepnames class eu.faircode.netguard.License$Info { *; }
-keep class eu.faircode.netguard.License { *; }
-keep class eu.faircode.netguard.License$Tier { *; }
-keep class eu.faircode.netguard.License$Info { *; }
-keepclassmembers class eu.faircode.netguard.License {
    static boolean isDeviceCompromised();
    static java.lang.String decryptLicense(java.lang.String);
    static java.lang.String encryptLicense(java.lang.String);
    static boolean isFeatureAccessible(android.content.Context, eu.faircode.netguard.License.Tier);
    static eu.faircode.netguard.License.Info getInfo(android.content.Context);
    static eu.faircode.netguard.License.Tier getTier(android.content.Context);
    static boolean activate(android.content.Context, java.lang.String);
    static void grantTier(android.content.Context, eu.faircode.netguard.License.Tier);
    static void clear(android.content.Context);
}
-keepclassmembers class eu.faircode.netguard.License$Tier {
    int rank;
    java.lang.String name();
}
-keepclassmembers class eu.faircode.netguard.License$Info {
    eu.faircode.netguard.License.Tier tier;
    java.lang.String email;
    java.lang.String reference;
    long issued;
}

# Enums are deserialized from Intent extras (ServiceSinkhole Command, etc.);
# R8 would otherwise strip the reflective values() lookup and crash at runtime.
-keepclassmembers enum * {
    public static **[] values();
    public static ** valueOf(java.lang.String);
}

#JNI
-keepclasseswithmembernames class * {
    native <methods>;
}

#JNI callbacks
-keep class eu.faircode.netguard.Allowed { *; }
-keep class eu.faircode.netguard.Packet { *; }
-keep class eu.faircode.netguard.ResourceRecord { *; }
-keep class eu.faircode.netguard.Usage { *; }
-keep class eu.faircode.netguard.ServiceSinkhole {
    void nativeExit(java.lang.String);
    void nativeError(int, java.lang.String);
    void logPacket(eu.faircode.netguard.Packet);
    void dnsResolved(eu.faircode.netguard.ResourceRecord);
    boolean isDomainBlocked(java.lang.String);
    int getUidQ(int, int, java.lang.String, int, java.lang.String, int);
    eu.faircode.netguard.Allowed isAddressAllowed(eu.faircode.netguard.Packet);
    void accountUsage(eu.faircode.netguard.Usage);
}

#AndroidX
-keep class androidx.appcompat.widget.** { *; }
-keep class androidx.appcompat.app.AppCompatViewInflater { <init>(...); }
-keepclassmembers class * implements android.os.Parcelable { static ** CREATOR; }

#Glide
-keep public class * implements com.bumptech.glide.module.GlideModule
-keep public class * extends com.bumptech.glide.module.AppGlideModule
-keep enum com.bumptech.glide.** {*;}
#-keep public enum com.bumptech.glide.load.resource.bitmap.ImageHeaderParser$** {
#    **[] $VALUES;
#    public *;
#}

#AdMob
-dontwarn com.google.android.gms.internal.**

# BouncyCastle (local HTTPS filtering)
-keep class org.bouncycastle.** { *; }
-dontwarn org.bouncycastle.**
