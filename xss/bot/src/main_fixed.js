// FIXED version of the /admin endpoint — SSRF mitigation (CWE-918)
// The vulnerable code passed an arbitrary user URL straight to superagent,
// allowing schemes such as http+unix:// (Docker socket -> RCE) and requests
// to internal services.

const net = require("net");
const dns = require("dns");

// A very small, explicit allow-list is the safest option.
// Example: only allow the public GitHub API.
const ALLOWED_HOSTS = new Set([
  "api.github.com",
]);

async function resolveHost(hostname) {
  return new Promise((resolve) => {
    dns.lookup(hostname, { all: true }, (err, addresses) => {
      if (err) return resolve([]);
      resolve((addresses || []).map((a) => a.address));
    });
  });
}

function isPrivateIp(ip) {
  if (net.isIPv4(ip)) {
    const octets = ip.split(".").map(Number);
    if (octets[0] === 10) return true;                                   // 10.0.0.0/8
    if (octets[0] === 172 && octets[1] >= 16 && octets[1] <= 31) return true; // 172.16.0.0/12
    if (octets[0] === 192 && octets[1] === 168) return true;             // 192.168.0.0/16
    if (octets[0] === 127) return true;                                  // loopback
    if (octets[0] === 169 && octets[1] === 254) return true;             // link-local
    if (octets[0] === 0) return true;                                    // 0.0.0.0/8
    return false;
  }
  // IPv6 loopback / link-local / unique-local
  const lower = ip.toLowerCase();
  if (lower === "::1" || lower === "::") return true;
  if (lower.startsWith("fe80:") || lower.startsWith("fc") || lower.startsWith("fd")) return true;
  return false;
}

async function isSafeUrl(rawUrl) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return false;
  }

  // Only plain HTTP(S) — blocks file://, gopher://, http+unix://, data://, etc.
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return false;
  }

  if (!ALLOWED_HOSTS.has(parsed.hostname)) {
    return false;
  }

  const ips = await resolveHost(parsed.hostname);
  for (const ip of ips) {
    if (isPrivateIp(ip)) {
      return false; // DNS-rebinding / internal-target protection
    }
  }

  return true;
}

// Inside the fixed route handler:
app.post("/admin", async (req, res) => {
  if (req.session.username !== "admin") {
    return res.status(403).send("You haven't access");
  }

  let { url, method, body } = req.body;
  if (!method) {
    return res.status(400).send("Specify the method");
  }

  method = method.toUpperCase();
  if (method !== "GET" && method !== "POST") {
    return res.status(400).send("Method not allowed");
  }

  if (!(await isSafeUrl(url))) {
    return res.status(400).send("URL not allowed by policy");
  }

  try {
    const response = await superagent[method.toLowerCase()](url)
      .set("Content-Type", "application/json")
      .send(body);
    res.render("admin", { response: response.body });
  } catch (error) {
    res.status(error.status || 500).send(`error: ${error.message}`);
  }
});
