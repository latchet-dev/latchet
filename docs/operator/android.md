# Latchet for Android

On Android 10 or later, download the [latest APK](https://get.latchet.dev/android/latchet.apk) and open it. Smaller APKs for a single processor type are on [GitHub Releases](https://github.com/latchet-dev/latchet-android/releases). If Android asks, allow your browser to install apps from this source. You can turn that permission off after installation.

Sign in and confirm the device in your browser, scan a QR code or paste a join key. Allow the VPN when Android asks. Use the switch to disconnect and reconnect.

Open a private service by its full network name in your browser. Only the local Latchet address block and private IPv4 routes use the VPN. Without an exit node, other names use the device’s resolver. Apps with their own encrypted DNS can bypass private name resolution. Access rules still apply.

If the network has an approved [exit node](../reference/recipe-full-tunnel-linux.md), the app shows **Use exit node**. Turn it on to send all IPv4 traffic through it. The local network stays reachable, and IPv6 is blocked while it is on so that nothing goes around the exit node. The exit node also looks up site names, so the network the device is on does not see which sites you open. This needs Latchet 0.2.9 or later on the exit node; with an older one, site names are still looked up by the network the device is on. Names ending in `.lan`, `.home.arpa` and `.localdomain` always are. If Android's Private DNS is set to a provider, Android asks that provider through the exit node instead, so the exit route has to allow `tcp:853`.
