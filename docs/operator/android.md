# Latchet for Android

On Android 10 or later, download the [latest APK](https://get.latchet.dev/android/latchet.apk) and open it. Smaller APKs for a single processor type are on [GitHub Releases](https://github.com/latchet-dev/latchet-android/releases). If Android asks, allow your browser to install apps from this source. You can turn that permission off after installation.

Sign in and confirm the device in your browser, scan a QR code or paste a join key. Allow the VPN when Android asks. Use the switch to disconnect and reconnect.

Open a private service by its full network name in your browser. Only the local Latchet address block and private IPv4 routes use the VPN. Other names use the device’s resolver. Apps with their own encrypted DNS can bypass private name resolution. Access rules still apply.

If the network has one approved [exit node](../reference/recipe-full-tunnel-linux.md), the app shows **Use exit node**. Turn it on to send all IPv4 traffic through it. When the network offers multiple exit nodes, the app shows an **Exit node** row instead, where you can choose **None**, **Auto**, or a specific exit node. The local network stays reachable, and IPv6 is blocked while it is on so that nothing goes around the exit node. Site names are still looked up by the network the device is on.
