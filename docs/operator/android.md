# Latchet for Android

On Android 10 or later, open [GitHub Releases](https://github.com/latchet-dev/latchet-android/releases) and download `latchet-arm64-v8a.apk` for a 64-bit ARM phone or `latchet-x86_64.apk` for x86_64. If unsure, choose `latchet-universal.apk`. Open the APK. If Android asks, allow your browser to install apps from this source. You can turn that permission off after installation.

Sign in and confirm the phone in your browser, scan a QR code or paste a join key. Allow the VPN when Android asks. Use the switch to disconnect and reconnect.

Open a private service by its full network name in your browser. Only the local Latchet address block and private IPv4 routes use the VPN. Other names use the phone’s resolver. Apps with their own encrypted DNS can bypass private name resolution. Access rules still apply.
