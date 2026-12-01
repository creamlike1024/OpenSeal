# gomobile bindings are called from native code.
-keep class go.** { *; }
-keep class org.openseal.core.** { *; }

# The OpenPGP API: clients unparcel these by class name.
-keep class org.openintents.openpgp.** { *; }
