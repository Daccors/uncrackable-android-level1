# Write-up — OWASP UnCrackable Android App Level 1

*Reverse engineering exercise on Android — static and dynamic analysis*

## 1. Context and objective

This write-up documents the analysis of **UnCrackable App for Android Level 1**, a challenge from the OWASP Mobile Security Testing Guide (MSTG). The application deliberately embeds several client-side protection mechanisms:

- root detection
- debug mode detection
- verification of a secret hardcoded and encrypted in the code

The goal is twofold: identify and bypass these protections, then extract the secret value expected by the application, combining static analysis (reading decompiled code) and dynamic analysis (runtime instrumentation with Frida).

**Application package (applicationId):** `owasp.mstg.uncrackable1`. **Internal Java class namespace:** `sg.vantagepoint.*`

This distinction between the application package name (declared in `AndroidManifest.xml`) and the internal class namespace was an initial source of confusion during the analysis.

## 2. Environment and tools

- Rooted Android emulator (AVD)
- `adb` for communication with the emulator
- `JADX` for static decompilation of the APK into readable pseudo-Java code
- `Frida` (Python client `frida-tools` + `frida-server` on the emulator) for dynamic instrumentation

## 3. Static analysis

### 3.1 Root detection — class `sg.vantagepoint.a.c`

```java
package sg.vantagepoint.a;

import android.os.Build;
import java.io.File;

public class c {
    public static boolean a() {
        for (String str : System.getenv("PATH").split(":")) {
            if (new File(str, "su").exists()) {
                return true;
            }
        }
        return false;
    }

    public static boolean b() {
        String str = Build.TAGS;
        return str != null && str.contains("test-keys");
    }

    public static boolean c() {
        for (String str : new String[]{"/system/app/Superuser.apk", "/system/xbin/daemonsu",
                "/system/etc/init.d/99SuperSUDaemon", "/system/bin/.ext/.su",
                "/system/etc/.has_su_daemon", "/system/etc/.installed_su_daemon",
                "/dev/com.koushikdutta.superuser.daemon/"}) {
            if (new File(str).exists()) {
                return true;
            }
        }
        return false;
    }
}
```

Three distinct detection techniques:

| Method | Technique |
| --- | --- |
| `a()` | Searches for the `su` binary in every directory listed in the `PATH` environment variable |
| `b()` | Checks whether `Build.TAGS` contains `test-keys`, the signature of AOSP/dev builds or custom ROMs, as opposed to `release-keys` on official manufacturer production builds |
| `c()` | Searches for files characteristic of known root installations (SuperSU, Superuser.apk, root daemon) |

Method `b()` is the subtlest: it doesn't detect root directly, but the fact that the firmware itself isn't an officially signed production build, an indirect but relevant signal, since rooting a device generally requires flashing an image that breaks this signature chain.

### 3.2 Call site in `onCreate`

```java
@Override
protected void onCreate(Bundle bundle) {
    if (c.a() || c.b() || c.c()) {
        a("Root detected!");
    }
    if (b.a(getApplicationContext())) {
        a("App is debuggable!");
    }
    super.onCreate(bundle);
    setContentView(R.layout.activity_main);
}
```

The three root checks are evaluated with logical OR: any one of them is enough to trigger the alert. A second, independent check verifies whether the app is running in debuggable mode via `sg.vantagepoint.a.b.a(Context)`.

### 3.3 Secret verification — class `sg.vantagepoint.uncrackable1.a`

```java
package sg.vantagepoint.uncrackable1;

public class a {
    public static boolean a(String str) {
        byte[] bArrA;
        byte[] bArr = new byte[0];
        try {
            bArrA = sg.vantagepoint.a.a.a(
                b("8d127684cbc37c17616d806cf50473cc"),
                Base64.decode("5UJiFctbmgbDoLXmpL12mkno8HT4Lv8dlat8FxR2GOc=", 0)
            );
        } catch (Exception e) {
            bArrA = bArr;
        }
        return str.equals(new String(bArrA));
    }

    public static byte[] b(String str) {
        // hex string to byte[] conversion
    }
}
```

Identified logic:

1. An AES key is hardcoded as a hexadecimal string, converted to bytes by `b()`.
2. A ciphertext is hardcoded in Base64.
3. `sg.vantagepoint.a.a.a(byte[] key, byte[] ciphertext)` decrypts this ciphertext (AES, presumably in ECB mode with PKCS7 padding) and returns a `byte[]`.
4. The result is compared as-is, in cleartext, against the user's input via `String.equals()`.

No derivation, no salting: this is a static, deterministic scheme, and therefore fully replayable once the key and ciphertext have been extracted.

## 4. Dynamic analysis environment (Frida)

The application is launched directly by Frida in spawn mode, so that hooks are already in place before `onCreate()` runs:

```bash
frida -U -f owasp.mstg.uncrackable1 -l hook.js
```

- `-U`: targets the device connected over USB (the emulator here)
- `-f`: spawn mode — the app is launched by Frida itself, allowing interception of the checks from `onCreate()` onward, before they execute
- `-l`: loads the hook script

## 5. Frida hook scripts

### 5.1 Skeleton and Java bridge

Any hook on Java/Kotlin code must run inside a `Java.perform()` block, which ensures the current thread is properly attached to the ART runtime before any class manipulation.

### 5.2 Bypassing root and debug detection

```javascript
Java.perform(function () {
    var RootCheck = Java.use("sg.vantagepoint.a.c");
    var DebugCheck = Java.use("sg.vantagepoint.a.b");

    RootCheck.a.implementation = function () {
        console.log("* c.a() called => we force false");
        return false;
    };

    RootCheck.b.implementation = function () {
        console.log("* c.b() called => we force false");
        return false;
    };

    RootCheck.c.implementation = function () {
        console.log("* c.c() called => we force false");
        return false;
    };

    DebugCheck.a.implementation = function (context) {
        console.log("* anti-debugger disabled");
        return false;
    };
});
```

Important methodological point: each `implementation` signature in JavaScript must match the number of arguments of the original Java method (zero for the three methods of `c`, one `Context` for the method of `b`), and the return type must stay consistent with what the JVM expects (`boolean` here).

Result: the three alert popups ("Root detected!" / "App is debuggable!") no longer appear, and the app proceeds normally to `setContentView`.

### 5.3 First approach — direct bypass of the secret verification

```javascript
var SecretCheck = Java.use("sg.vantagepoint.uncrackable1.a");

SecretCheck.a.implementation = function (str) {
    console.log("* force validation to true");
    return true;
};
```

This approach forces the final comparison to always return `true`, regardless of user input. It validates that the whole toolchain works end to end, but doesn't reveal the actual secret, it's a bypass, not an information extraction.

### 5.4 Second approach — extracting the real secret (pass-through hook)

Rather than replacing the decryption logic, the goal here is to observe its result without altering its behavior, by letting the original Java code execute and intercepting only its return value.

```javascript
Java.perform(function () {
    var SecretCheck = Java.use("sg.vantagepoint.a.a");

    SecretCheck.a.implementation = function (key, cipher) {
        var secret = this.a(key, cipher);
        var secretStr = Java.use("java.lang.String").$new(secret);
        console.log(secretStr);
        return secret;
    };
});
```

Key points of this implementation:

- `this.a(key, cipher)` calls the original Java code (not a replaced version), guaranteeing that the app's behavior isn't altered, this is observation, not cheating.
- The `byte[] to String` conversion via `Java.use("java.lang.String").$new(...)` exactly reproduces what the original code does (`new String(bArrA)`), producing a readable value in the logs.
- The final `return` sends back the original `byte[]`, not the `String` version, in order to respect the signature expected by the rest of the calling code (`byte[] a(byte[] key, byte[] ciphertext)`).

## 6. Results

The final script makes it possible to:

1. Launch the application without triggering any root or debug alert
2. Observe, in clear text in the Frida logs, the secret expected by the application, decrypted via its own native code (AES with a hardcoded key and ciphertext)
3. Verify, by manually entering this secret in the text field (with no bypass of the comparison itself), that the "Success!" message is displayed, confirming that this is indeed the real value, and not merely an artificial workaround of the check

## 7. Weakness analysis and recommendations

| Weakness observed | Recommendation |
| --- | --- |
| AES key and ciphertext hardcoded in the bytecode | Never store a secret or cryptographic key in client-side code; use the Android Keystore for any sensitive cryptographic operation |
| Root/debug detection based solely on client-side heuristics | Any critical security logic must be validated server-side; client-side checks are inherently bypassable via dynamic instrumentation |
| Absence of effective obfuscation (readable class/method names) | Use ProGuard/R8 in aggressive obfuscation mode, or even commercial anti-reverse protections for high-stakes apps |
| No detection of dynamic instrumentation (Frida, Xposed) | Implement detection of Frida library injection (scanning `/proc/[pid]/maps`, detecting `frida-server`'s default ports, etc.), in addition to existing defenses |

## 8. Next steps

- **UnCrackable Android Level 2**: moves part of the anti-tampering logic into a native library (`.so`, JNI), requiring native binary analysis tools (Ghidra/IDA) in addition to Frida.
- **UnCrackable Android Level 3**: increased complexity in obfuscation and anti-tampering.
- **Network-oriented challenges (SSL Pinning bypass)**: use Frida to disable certificate pinning (hooking `CertificatePinner` or an equivalent depending on the HTTP library used), then intercept traffic with Burp Suite to analyze API exchanges in clear text, relevant only for applications that actually communicate with a server, which is not the case for UnCrackable Level 1.
