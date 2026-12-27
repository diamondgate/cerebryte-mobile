# libcerebryte_crypto.so binds to the shim's native methods by their class and method names, so a
# minifying build must keep both.
-keepclasseswithmembernames class expo.modules.cerebrytecrypto.crypto.BoringSsl {
    native <methods>;
}
