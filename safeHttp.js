// HTTP client for fetching user-supplied URLs. Refuses anything that points at
// a private or local address, including via DNS or redirects.
const dns = require('dns');
const net = require('net');
const http = require('http');
const https = require('https');
const axios = require('axios');

const blocked = new net.BlockList();
[
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8],
  ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.168.0.0', 16],
  ['198.18.0.0', 15], ['224.0.0.0', 4], ['240.0.0.0', 4],
].forEach(([ip, bits]) => blocked.addSubnet(ip, bits, 'ipv4'));

// IPv6: only ordinary global addresses (2000::/3) are allowed, minus 6to4.
const globalV6 = new net.BlockList();
globalV6.addSubnet('2000::', 3, 'ipv6');
blocked.addSubnet('2002::', 16, 'ipv6');

function isPublicAddress(ip) {
  const family = net.isIP(ip);
  if (family === 4) return !blocked.check(ip, 'ipv4');
  if (family === 6) return globalV6.check(ip, 'ipv6') && !blocked.check(ip, 'ipv6');
  return false;
}

const REFUSED = 'That address is not allowed.';

function refusedError() {
  const err = new Error(REFUSED);
  err.statusCode = 400;
  return err;
}

// Throws for non-web protocols, odd ports, local names and private IP literals.
function assertAllowedUrl(raw) {
  let url;
  try {
    url = new URL(raw);
  } catch {
    throw refusedError();
  }
  const host = url.hostname.replace(/^\[|\]$/g, '').replace(/\.$/, '');
  const badProtocol = url.protocol !== 'http:' && url.protocol !== 'https:';
  const badHost = net.isIP(host)
    ? !isPublicAddress(host)
    : !host.includes('.') || /\.(local|localhost|internal)$/i.test(host);
  if (badProtocol || url.port || url.username || url.password || badHost) {
    throw refusedError();
  }
}

// Checks the address actually being connected to, so DNS tricks don't work.
function safeLookup(hostname, options, callback) {
  dns.lookup(hostname, { ...options, all: true }, (err, addresses) => {
    if (err) return callback(err);
    if (!addresses.length || !addresses.every((a) => isPublicAddress(a.address))) {
      return callback(refusedError());
    }
    if (options.all) return callback(null, addresses);
    return callback(null, addresses[0].address, addresses[0].family);
  });
}

const client = axios.create({
  httpAgent: new http.Agent({ lookup: safeLookup }),
  httpsAgent: new https.Agent({ lookup: safeLookup }),
  proxy: false,
  timeout: 10000,
  maxRedirects: 5,
  maxContentLength: 5 * 1024 * 1024,
  responseType: 'text',
  beforeRedirect: (options) => {
    const target = options.href || `${options.protocol}//${options.hostname}${options.path || ''}`;
    assertAllowedUrl(target);
  },
});

async function safeGet(url, config) {
  assertAllowedUrl(url);
  return client.get(url, config);
}

module.exports = { safeGet, assertAllowedUrl, isPublicAddress };
