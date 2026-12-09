// Evaluates a proxy auto-configuration script the way a browser does and prints
// what it returns for each URL given on the command line.
//
// Usage: node pac_eval.js URL... < proxy.pac
//
// The script runs in a bare JavaScript context that has only the helper a browser
// provides and the script uses (isInNet). dnsResolve throws: a script that
// asks the DNS about a private name would leak it, and the lab fails then.
"use strict";
const fs = require("fs");
const vm = require("vm");

function toNumber(address) {
  return address.split(".").reduce((sum, part) => sum * 256 + Number(part), 0);
}

function isInNet(host, pattern, mask) {
  if (!/^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/.test(host)) {
    throw new Error("isInNet would resolve the name " + host);
  }
  // Compare with division, not bit operations: JavaScript's are signed 32 bit.
  // A contiguous mask leaves blocks of this many addresses (1 for a /32).
  const size = 2 ** 32 - toNumber(mask);
  return Math.floor(toNumber(host) / size) === Math.floor(toNumber(pattern) / size);
}

const context = {
  isInNet,
  dnsResolve() {
    throw new Error("the script asked the DNS");
  },
};
vm.createContext(context);
vm.runInContext(fs.readFileSync(0, "utf8"), context);

for (const url of process.argv.slice(2)) {
  const host = new URL(url).hostname;
  const answer = vm.runInContext(
    "FindProxyForURL(" + JSON.stringify(url) + "," + JSON.stringify(host) + ")",
    context,
  );
  console.log(url + " " + answer);
}
