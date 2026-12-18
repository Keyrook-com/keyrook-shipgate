  // Browser stand-ins for the two Node APIs that src/core uses, inlined into the
  // Playground bundle by tools/lib/core-loader.mjs. Both are synchronous like
  // Node's, so the TypeScript engines run unchanged:
  //   - `node:crypto`: SHA-256 and HMAC-SHA256 (FIPS 180-4 / RFC 2104) in plain JS.
  //   - `Buffer`: utf8 / base64 / base64url / hex conversions, decoding base64
  //     the way Node does (both alphabets, invalid characters skipped, stops at "=").
  // `npm run benchmark` checks that this bundle returns the same findings,
  // fingerprints, redactions, scores and warnings as Node on every corpus case.
  var __utf8Encoder = new TextEncoder();
  var __utf8Decoder = new TextDecoder('utf-8');

  var __B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  var __B64URL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  var __B64_VALUES = (function () {
    var table = new Int16Array(128).fill(-1);
    for (var i = 0; i < 64; i += 1) table[__B64.charCodeAt(i)] = i;
    table[45] = 62; // '-'
    table[95] = 63; // '_'
    return table;
  })();

  function __b64decode(text) {
    var out = new Uint8Array(Math.ceil((text.length * 3) / 4));
    var n = 0;
    var acc = 0;
    var bits = 0;
    for (var i = 0; i < text.length; i += 1) {
      var code = text.charCodeAt(i);
      if (code === 61) break; // '=' ends the data, as in Node
      var value = code < 128 ? __B64_VALUES[code] : -1;
      if (value < 0) continue; // whitespace and invalid characters are skipped, as in Node
      acc = ((acc << 6) | value) & 0xffffff;
      bits += 6;
      if (bits >= 8) {
        bits -= 8;
        out[n] = (acc >> bits) & 0xff;
        n += 1;
      }
    }
    return out.slice(0, n);
  }

  function __b64encode(bytes, urlSafe) {
    var alphabet = urlSafe ? __B64URL : __B64;
    var out = '';
    var i = 0;
    for (; i + 2 < bytes.length; i += 3) {
      var triple = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
      out += alphabet[(triple >> 18) & 63] + alphabet[(triple >> 12) & 63] + alphabet[(triple >> 6) & 63] + alphabet[triple & 63];
    }
    var rest = bytes.length - i;
    if (rest === 1) {
      var one = bytes[i] << 16;
      out += alphabet[(one >> 18) & 63] + alphabet[(one >> 12) & 63] + (urlSafe ? '' : '==');
    } else if (rest === 2) {
      var two = (bytes[i] << 16) | (bytes[i + 1] << 8);
      out += alphabet[(two >> 18) & 63] + alphabet[(two >> 12) & 63] + alphabet[(two >> 6) & 63] + (urlSafe ? '' : '=');
    }
    return out;
  }

  function __hex(bytes) {
    var out = '';
    for (var i = 0; i < bytes.length; i += 1) out += (bytes[i] < 16 ? '0' : '') + bytes[i].toString(16);
    return out;
  }

  function __BufferShim(bytes) {
    this._bytes = bytes;
    this.length = bytes.length;
  }
  __BufferShim.from = function (value, encoding) {
    if (value instanceof __BufferShim) return new __BufferShim(value._bytes.slice());
    if (value instanceof Uint8Array) return new __BufferShim(new Uint8Array(value));
    if (typeof value !== 'string') throw new TypeError('Buffer shim: unsupported input');
    var enc = String(encoding || 'utf8').toLowerCase();
    if (enc === 'base64' || enc === 'base64url') return new __BufferShim(__b64decode(value));
    if (enc === 'hex') {
      var bytes = new Uint8Array(value.length >> 1);
      for (var i = 0; i < bytes.length; i += 1) bytes[i] = parseInt(value.substr(i * 2, 2), 16);
      return new __BufferShim(bytes);
    }
    if (enc === 'utf8' || enc === 'utf-8') return new __BufferShim(__utf8Encoder.encode(value));
    throw new TypeError('Buffer shim: unsupported encoding ' + enc);
  };
  __BufferShim.prototype.toString = function (encoding) {
    var enc = String(encoding || 'utf8').toLowerCase();
    if (enc === 'utf8' || enc === 'utf-8') return __utf8Decoder.decode(this._bytes);
    if (enc === 'base64') return __b64encode(this._bytes, false);
    if (enc === 'base64url') return __b64encode(this._bytes, true);
    if (enc === 'hex') return __hex(this._bytes);
    throw new TypeError('Buffer shim: unsupported encoding ' + enc);
  };

  var __K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ]);

  function __sha256(bytes) {
    var H = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
    var length = bytes.length;
    var total = Math.ceil((length + 9) / 64) * 64;
    var padded = new Uint8Array(total);
    padded.set(bytes);
    padded[length] = 0x80;
    var bitsHigh = Math.floor(length / 0x20000000);
    var bitsLow = (length * 8) >>> 0;
    padded[total - 8] = bitsHigh >>> 24;
    padded[total - 7] = bitsHigh >>> 16;
    padded[total - 6] = bitsHigh >>> 8;
    padded[total - 5] = bitsHigh;
    padded[total - 4] = bitsLow >>> 24;
    padded[total - 3] = bitsLow >>> 16;
    padded[total - 2] = bitsLow >>> 8;
    padded[total - 1] = bitsLow;
    var W = new Uint32Array(64);
    for (var offset = 0; offset < total; offset += 64) {
      var i;
      for (i = 0; i < 16; i += 1) {
        var p = offset + i * 4;
        W[i] = (padded[p] << 24) | (padded[p + 1] << 16) | (padded[p + 2] << 8) | padded[p + 3];
      }
      for (i = 16; i < 64; i += 1) {
        var w15 = W[i - 15];
        var w2 = W[i - 2];
        var s0 = ((w15 >>> 7) | (w15 << 25)) ^ ((w15 >>> 18) | (w15 << 14)) ^ (w15 >>> 3);
        var s1 = ((w2 >>> 17) | (w2 << 15)) ^ ((w2 >>> 19) | (w2 << 13)) ^ (w2 >>> 10);
        W[i] = W[i - 16] + s0 + W[i - 7] + s1;
      }
      var a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
      for (i = 0; i < 64; i += 1) {
        var S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
        var ch = (e & f) ^ (~e & g);
        var t1 = (h + S1 + ch + __K[i] + W[i]) | 0;
        var S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
        var maj = (a & b) ^ (a & c) ^ (b & c);
        var t2 = (S0 + maj) | 0;
        h = g;
        g = f;
        f = e;
        e = (d + t1) >>> 0;
        d = c;
        c = b;
        b = a;
        a = (t1 + t2) >>> 0;
      }
      H[0] += a; H[1] += b; H[2] += c; H[3] += d; H[4] += e; H[5] += f; H[6] += g; H[7] += h;
    }
    var out = new Uint8Array(32);
    for (var j = 0; j < 8; j += 1) {
      out[j * 4] = H[j] >>> 24;
      out[j * 4 + 1] = H[j] >>> 16;
      out[j * 4 + 2] = H[j] >>> 8;
      out[j * 4 + 3] = H[j];
    }
    return out;
  }

  function __concat(parts) {
    var size = 0;
    for (var i = 0; i < parts.length; i += 1) size += parts[i].length;
    var out = new Uint8Array(size);
    var at = 0;
    for (var k = 0; k < parts.length; k += 1) {
      out.set(parts[k], at);
      at += parts[k].length;
    }
    return out;
  }

  function __hmacSha256(keyBytes, message) {
    var key = keyBytes.length > 64 ? __sha256(keyBytes) : keyBytes;
    var inner = new Uint8Array(64);
    var outer = new Uint8Array(64);
    for (var i = 0; i < 64; i += 1) {
      var byte = i < key.length ? key[i] : 0;
      inner[i] = byte ^ 0x36;
      outer[i] = byte ^ 0x5c;
    }
    return __sha256(__concat([outer, __sha256(__concat([inner, message]))]));
  }

  function __toBytes(input, encoding) {
    if (input instanceof __BufferShim) return input._bytes;
    if (input instanceof Uint8Array) return input;
    return __BufferShim.from(String(input), encoding || 'utf8')._bytes;
  }

  function __digest(bytes, encoding) {
    var buffer = new __BufferShim(bytes);
    return encoding ? buffer.toString(encoding) : buffer;
  }

  function __Hasher(finish) {
    this._parts = [];
    this._finish = finish;
  }
  __Hasher.prototype.update = function (input, encoding) {
    this._parts.push(__toBytes(input, encoding));
    return this;
  };
  __Hasher.prototype.digest = function (encoding) {
    return __digest(this._finish(__concat(this._parts)), encoding);
  };

  var __shimModules = {
    'node:crypto': {
      createHash: function (algorithm) {
        if (String(algorithm).toLowerCase() !== 'sha256') throw new Error('crypto shim: only sha256');
        return new __Hasher(__sha256);
      },
      createHmac: function (algorithm, key) {
        if (String(algorithm).toLowerCase() !== 'sha256') throw new Error('crypto shim: only sha256');
        var keyBytes = __toBytes(key, 'utf8');
        return new __Hasher(function (message) {
          return __hmacSha256(keyBytes, message);
        });
      },
      randomBytes: function (size) {
        var bytes = new Uint8Array(size);
        globalThis.crypto.getRandomValues(bytes);
        return new __BufferShim(bytes);
      },
      timingSafeEqual: function (left, right) {
        var a = __toBytes(left);
        var b = __toBytes(right);
        if (a.length !== b.length) throw new RangeError('Input buffers must have the same byte length');
        var diff = 0;
        for (var i = 0; i < a.length; i += 1) diff |= a[i] ^ b[i];
        return diff === 0;
      },
    },
  };
