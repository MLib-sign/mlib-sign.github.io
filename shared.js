'use strict';
// Shared verification, origin/frame guard, i18n, and theme helpers for M-Lib signing pages.
// Static browser code: no libraries, no build step, no storage, no analytics.
(function initMLibSignShared(globalObj) {
  // Replace with "<owner>/<repo>" when publishing to https://<SIGN_ORG>.github.io/
  const RELEASE_REPO = 'wenor555-crypto/mlib-releases';
  // Must stay equal to lib/engine.js:FROZEN_LEGACY_PUBLIC_KEY (checked by unit test).
  const LAPTOP_PUBLIC_KEY = 'f7f812fd41d65337159513c7a967e75deeb8a06e2d16560c143bb6cab0ad5558';
  // Must stay false in production / committed source (tests run on https://<test>.github.io via interception).
  const ALLOW_LOCALHOST_FOR_TESTS = false;

  const ENGINE_FILE_NAMES = Object.freeze(['app.py', 'mlib_engine.py', 'music_catalog.py', 'requirements.txt']);
  const MAX_FILE_BYTES = 1024 * 1024; // 1 MB per downloaded file
  const MAX_RELEASE = 2147483647; // 2^31 - 1
  const MAX_PASSKEY_BYTES = 4096;
  const MIN_AUTH_DATA_BYTES = 37;
  const MAX_AUTH_DATA_BYTES = 512;
  const MAX_CLIENT_DATA_BYTES = 1024;
  const MAX_SIG_BYTES = 80;
  const PASSKEY_REQUIRED_KEYS = Object.freeze([
    'alg',
    'authenticatorData',
    'clientDataJSON',
    'credentialId',
    'signature',
    'v',
  ]);

  const P256_P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
  const P256_A = 0xffffffff00000001000000000000000000000000fffffffffffffffffffffffcn;
  const P256_B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn;
  const P256_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
  const P256_SPKI_PREFIX_HEX = '3059301306072a8648ce3d020106082a8648ce3d030107034200';
  const ED25519_SPKI_PREFIX_HEX = '302a300506032b6570032100';

  const utf8FatalDecoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
  const utf8Encoder = new TextEncoder();

  function modP(v) {
    const r = v % P256_P;
    return r < 0n ? r + P256_P : r;
  }

  function bytesToHex(bytes) {
    let out = '';
    for (let i = 0; i < bytes.length; i += 1) {
      out += bytes[i].toString(16).padStart(2, '0');
    }
    return out;
  }

  function hexToBytes(hex) {
    if (typeof hex !== 'string' || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) return null;
    const out = new Uint8Array(hex.length / 2);
    for (let i = 0; i < out.length; i += 1) {
      out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  }

  function encodeBase64Url(bytes) {
    const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    let bin = '';
    for (let i = 0; i < arr.length; i += 1) {
      bin += String.fromCharCode(arr[i]);
    }
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
  }

  function decodeStrictBase64Url(str) {
    if (typeof str !== 'string' || str.length === 0) return null;
    if (str.length % 4 === 1) return null;
    if (!/^[A-Za-z0-9_-]+$/.test(str)) return null;
    try {
      const padded = str.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (str.length % 4)) % 4);
      const bin = atob(padded);
      const out = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i += 1) {
        out[i] = bin.charCodeAt(i);
      }
      if (encodeBase64Url(out) !== str) return null;
      return out;
    } catch {
      return null;
    }
  }

  function bytesEqual(a, b) {
    if (!a || !b || a.length !== b.length) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i += 1) diff |= a[i] ^ b[i];
    return diff === 0;
  }

  async function sha256Bytes(data) {
    const input = typeof data === 'string' ? utf8Encoder.encode(data) : data instanceof Uint8Array ? data : new Uint8Array(data);
    const digest = await crypto.subtle.digest('SHA-256', input);
    return new Uint8Array(digest);
  }

  async function sha256Hex(data) {
    return bytesToHex(await sha256Bytes(data));
  }

  function formatFingerprint(hex) {
    return String(hex || '')
      .toLowerCase()
      .replace(/[^0-9a-f]/g, '')
      .replace(/(.{4})(?=.)/g, '$1 ');
  }

  function formatFingerprintRows(hex, groupsPerRow) {
    const clean = String(hex || '')
      .toLowerCase()
      .replace(/[^0-9a-f]/g, '');
    const groups = [];
    for (let i = 0; i < clean.length; i += 4) {
      groups.push(clean.slice(i, i + 4));
    }
    const perRow = Math.max(1, Number(groupsPerRow) || groups.length);
    const rows = [];
    for (let i = 0; i < groups.length; i += perRow) {
      rows.push(groups.slice(i, i + perRow).join(' '));
    }
    return rows.join('\n');
  }

  async function computeEnrolmentFingerprint(rpId, credentialId, publicKeyHex) {
    const full = await sha256Hex(`${rpId}\n${credentialId}\n${String(publicKeyHex).toLowerCase()}`);
    return full.slice(0, 24);
  }

  /**
   * Strict RFC 8259 JSON parser matching lib/engine-verify.js:
   * rejects BOM, duplicate keys in any object, NaN/Infinity, and non-integer literals for integerOnlyKeys.
   */
  function parseStrictJsonObject(rawText, { integerOnlyKeys = null, maxDepth = 16 } = {}) {
    if (typeof rawText !== 'string' || rawText.length === 0) return null;
    if (rawText.charCodeAt(0) === 0xfeff) return null;
    let i = 0;
    const n = rawText.length;

    function skipWs() {
      while (i < n) {
        const c = rawText.charCodeAt(i);
        if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) i += 1;
        else break;
      }
    }

    function parseString() {
      if (rawText.charCodeAt(i) !== 0x22) throw new Error('expected quote');
      const start = i;
      i += 1;
      while (i < n) {
        const c = rawText.charCodeAt(i);
        if (c === 0x22) {
          i += 1;
          return JSON.parse(rawText.slice(start, i));
        }
        if (c === 0x5c) {
          i += 2;
          if (i > n) throw new Error('unterminated escape');
        } else if (c < 0x20) {
          throw new Error('unescaped control char');
        } else {
          i += 1;
        }
      }
      throw new Error('unterminated string');
    }

    function parseNumber(currentKey) {
      const start = i;
      if (rawText[i] === '-') i += 1;
      if (i >= n) throw new Error('bad number');
      if (rawText[i] === '0') {
        i += 1;
      } else if (rawText[i] >= '1' && rawText[i] <= '9') {
        while (i < n && rawText[i] >= '0' && rawText[i] <= '9') i += 1;
      } else {
        throw new Error('bad number');
      }
      let hasFracOrExp = false;
      if (i < n && rawText[i] === '.') {
        hasFracOrExp = true;
        i += 1;
        if (i >= n || rawText[i] < '0' || rawText[i] > '9') throw new Error('bad fraction');
        while (i < n && rawText[i] >= '0' && rawText[i] <= '9') i += 1;
      }
      if (i < n && (rawText[i] === 'e' || rawText[i] === 'E')) {
        hasFracOrExp = true;
        i += 1;
        if (i < n && (rawText[i] === '+' || rawText[i] === '-')) i += 1;
        if (i >= n || rawText[i] < '0' || rawText[i] > '9') throw new Error('bad exponent');
        while (i < n && rawText[i] >= '0' && rawText[i] <= '9') i += 1;
      }
      const token = rawText.slice(start, i);
      if (integerOnlyKeys && currentKey && integerOnlyKeys.has(currentKey) && hasFracOrExp) {
        throw new Error(`non-integer literal for ${currentKey}`);
      }
      return JSON.parse(token);
    }

    function parseValue(depth, currentKey) {
      if (depth > maxDepth) throw new Error('max depth exceeded');
      skipWs();
      if (i >= n) throw new Error('unexpected end');
      const ch = rawText[i];
      if (ch === '{') return parseObject(depth + 1);
      if (ch === '[') return parseArray(depth + 1);
      if (ch === '"') return parseString();
      if (ch === 't') {
        if (rawText.slice(i, i + 4) !== 'true') throw new Error('bad true');
        i += 4;
        return true;
      }
      if (ch === 'f') {
        if (rawText.slice(i, i + 5) !== 'false') throw new Error('bad false');
        i += 5;
        return false;
      }
      if (ch === 'n') {
        if (rawText.slice(i, i + 4) !== 'null') throw new Error('bad null');
        i += 4;
        return null;
      }
      if (ch === '-' || (ch >= '0' && ch <= '9')) return parseNumber(currentKey);
      throw new Error('unexpected token');
    }

    function parseArray(depth) {
      i += 1;
      const out = [];
      skipWs();
      if (i < n && rawText[i] === ']') {
        i += 1;
        return out;
      }
      while (true) {
        out.push(parseValue(depth, null));
        skipWs();
        if (rawText[i] === ',') {
          i += 1;
        } else if (rawText[i] === ']') {
          i += 1;
          return out;
        } else {
          throw new Error('expected , or ]');
        }
      }
    }

    function parseObject(depth) {
      i += 1;
      const out = {};
      const seen = new Set();
      skipWs();
      if (i < n && rawText[i] === '}') {
        i += 1;
        return out;
      }
      while (true) {
        skipWs();
        const key = parseString();
        if (seen.has(key)) throw new Error(`duplicate key: ${key}`);
        seen.add(key);
        skipWs();
        if (rawText[i] !== ':') throw new Error('expected :');
        i += 1;
        const val = parseValue(depth, key);
        Object.defineProperty(out, key, { value: val, enumerable: true, writable: true, configurable: true });
        skipWs();
        if (rawText[i] === ',') {
          i += 1;
        } else if (rawText[i] === '}') {
          i += 1;
          return out;
        } else {
          throw new Error('expected , or }');
        }
      }
    }

    try {
      skipWs();
      if (rawText[i] !== '{') return null;
      const result = parseObject(1);
      skipWs();
      if (i !== n) return null;
      return result;
    } catch {
      return null;
    }
  }

  function bigIntToFixed32(val) {
    const hex = val.toString(16).padStart(64, '0');
    return hexToBytes(hex);
  }

  /**
   * Strict DER ECDSA signature parser + conversion to 64-byte raw IEEE P1363 (r || s) for WebCrypto.
   */
  function parseStrictDerEcdsa(buf) {
    if (!(buf instanceof Uint8Array) || buf.length < 8 || buf.length > MAX_SIG_BYTES) return null;
    if (buf[0] !== 0x30) return null;
    const seqLen = buf[1];
    if (seqLen >= 0x80 || 2 + seqLen !== buf.length) return null;

    let pos = 2;
    const ints = [];
    for (let idx = 0; idx < 2; idx += 1) {
      if (pos + 2 > buf.length || buf[pos] !== 0x02) return null;
      const len = buf[pos + 1];
      if (len === 0 || len >= 0x80 || pos + 2 + len > buf.length) return null;
      const slice = buf.subarray(pos + 2, pos + 2 + len);
      if ((slice[0] & 0x80) !== 0) return null;
      if (len > 1 && slice[0] === 0x00 && (slice[1] & 0x80) === 0) return null;
      const val = BigInt('0x' + bytesToHex(slice));
      if (val < 1n || val >= P256_N) return null;
      ints.push(val);
      pos += 2 + len;
    }
    if (pos !== buf.length) return null;
    const raw64 = new Uint8Array(64);
    raw64.set(bigIntToFixed32(ints[0]), 0);
    raw64.set(bigIntToFixed32(ints[1]), 32);
    return { r: ints[0], s: ints[1], raw64 };
  }

  function validateP256SpkiHex(hex) {
    if (typeof hex !== 'string' || !/^[0-9a-fA-F]{182}$/.test(hex)) return null;
    const lower = hex.toLowerCase();
    if (!lower.startsWith(P256_SPKI_PREFIX_HEX + '04')) return null;
    const x = BigInt('0x' + lower.slice(54, 118));
    const y = BigInt('0x' + lower.slice(118, 182));
    if (x < 0n || x >= P256_P || y < 0n || y >= P256_P) return null;
    const lhs = modP(y * y);
    const rhs = modP(modP(x * x) * x + P256_A * x + P256_B);
    if (lhs !== rhs) return null;
    return hexToBytes(lower);
  }

  function validatePasskeyPins(pins) {
    if (!pins || typeof pins !== 'object') return null;
    const rpId = typeof pins.rpId === 'string' ? pins.rpId : '';
    const origin = typeof pins.origin === 'string' ? pins.origin : '';
    const credentialId = typeof pins.credentialId === 'string' ? pins.credentialId : '';
    const publicKey = typeof pins.publicKey === 'string' ? pins.publicKey : '';
    if (!rpId || !origin || !credentialId || !publicKey) return null;
    if (!/^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/.test(rpId) || rpId.includes('..')) return null;
    if (origin !== `https://${rpId}`) return null;
    if (!decodeStrictBase64Url(credentialId)) return null;
    const spkiDer = validateP256SpkiHex(publicKey);
    if (!spkiDer) return null;
    return { rpId, origin, credentialId, publicKey: publicKey.toLowerCase(), spkiDer };
  }

  function extractEngineRelease(source) {
    if (typeof source !== 'string') return null;
    const lines = source.replace(/\r\n/g, '\n').split('\n');
    const matches = [];
    for (const line of lines) {
      if (/^\s*ENGINE_RELEASE\b/.test(line)) {
        const m = /^ENGINE_RELEASE\s*=\s*([1-9][0-9]{0,9})\s*$/.exec(line);
        if (!m) return null;
        const val = Number(m[1]);
        if (!Number.isInteger(val) || val < 1 || val > MAX_RELEASE) return null;
        matches.push(val);
      }
    }
    return matches.length === 1 ? matches[0] : null;
  }

  // Writes to a pin or to ENGINE_RELEASE outside its one plain line, and the Python tools for writing
  // a name indirectly. Helps the owner notice a key change; it is no proof that there is none,
  // because code can always be written differently. The proof is the reviewed fingerprint.
  const PIN_NAMES = '(?:ENGINE_RELEASE|MANIFEST_PUBLIC_KEY|PASSKEY_(?:RP_ID|ORIGIN|CREDENTIAL_ID|PUBLIC_KEY))';
  const PIN_LINE_RE = new RegExp(`^${PIN_NAMES}[ \\t]*=[ \\t]*(?:"[^"\\n]*"|[0-9]+)[ \\t]*$`, 'gm');
  const PIN_WRITE_RES = [
    new RegExp(`\\b${PIN_NAMES}[\\s)\\]]*(?::[^=\\n]*)?(?:[-+*/|&^%@:]|//|\\*\\*|<<|>>)?=(?!=)`), // assignment or keyword argument
    new RegExp(`["']${PIN_NAMES}["']`), // the name as text
    new RegExp(`\\b(?:global|nonlocal|del|as|for|import)\\b[^\\n]*\\b${PIN_NAMES}\\b`),
    new RegExp(`\\b(?:def|class)\\s+${PIN_NAMES}\\b|\\bimport\\s*\\*`),
    new RegExp(`^[\\w\\s,()*.[\\]]*\\b${PIN_NAMES}\\s*,[\\w\\s,()*.[\\]]*=(?!=)`, 'm'), // a, PIN, b = ...
    /(?<![\w.])(?:exec|eval|globals|locals|vars|setattr|delattr|__import__|compile)\s*\(/,
    /\b(?:__dict__|__builtins__|importlib|setattr|__setattr__|f_globals)\b|\bsys\s*\.\s*modules\b/,
    // Python reaching its own variables: frames, function globals and defaults, the interpreter itself
    /\b(?:inspect|ctypes|gc|builtins|currentframe|_getframe|f_locals|f_back|tb_frame|gi_frame|cr_frame|ag_frame|__globals__|__defaults__|__kwdefaults__|__code__|__closure__)\b/,
  ];

  // A pin name may only appear on its own plain line or on one of these lines, exactly as they are in the
  // reviewed engine/mlib_engine.py (where the engine reads the pins). Any other line with a pin name is
  // refused, whatever Python it is: a pattern list can always be dodged, a fixed list of lines cannot.
  // A `match` statement could turn a dict line into a write, and a line ending in a backslash could
  // join lines in ways this check does not see, so both are refused too. If mlib_engine.py changes one
  // of these lines, change it here as well (tests/server/signing-page.test.js checks that they agree).
  const PIN_READ_LINES = new Set([
    "_ENGINE_RELEASE_LINE_RE = re.compile(r\"ENGINE_RELEASE[ \\t]*=[ \\t]*([1-9][0-9]{0,9})[ \\t]*\")",
    "        if re.match(r\"^[ \\t]*ENGINE_RELEASE\\b\", line):",
    "def verify_manifest_v2(manifest, public_key=MANIFEST_PUBLIC_KEY, passkey_pins=None):",
    "        \"rpId\": PASSKEY_RP_ID,",
    "        \"origin\": PASSKEY_ORIGIN,",
    "        \"credentialId\": PASSKEY_CREDENTIAL_ID,",
    "        \"publicKey\": PASSKEY_PUBLIC_KEY,",
    "def update_files(client, app_dir, public_key=MANIFEST_PUBLIC_KEY, passkey_pins=None, current_release=ENGINE_RELEASE):",
    "                \"Refusing engine downgrade: manifest release %s is lower than minimum allowed ENGINE_RELEASE %s (running=%s, disk=%s)\",",
    "                    \"Engine file ENGINE_RELEASE (%s) disagrees with manifest release (%s); refusing\",",
    "                    \"Downloaded mlib_engine.py ENGINE_RELEASE (%s) disagrees with manifest release (%s); refusing to replace any files\","
  ]);
  const PIN_USE_RE = new RegExp(`(?<![\\w.])${PIN_NAMES}(?!\\w)`);

  function hasUnexpectedPinUse(rest) {
    return rest.split('\n').some(
      (line) => (PIN_USE_RE.test(line) && !PIN_READ_LINES.has(line)) || /^\s*(?:match|case)\b/.test(line) || /\\$/.test(line)
    );
  }

  function hasHiddenPinWrite(source) {
    const rest = source.replace(PIN_LINE_RE, '');
    return PIN_WRITE_RES.some((re) => re.test(rest)) || hasUnexpectedPinUse(rest);
  }

  function extractPinsFromEngineSource(source) {
    if (typeof source !== 'string') return null;
    const norm = source.replace(/\r\n/g, '\n');
    // Python also breaks lines at a lone carriage return, so code could hide behind a pin.
    if (/[^\t\n\x20-\x7e]/.test(norm) || hasHiddenPinWrite(norm)) return null;
    const readStr = (name, { optional = false } = {}) => {
      const hasDecl = new RegExp(`^[ \\t]*${name}\\b`, 'm').test(norm);
      if (!hasDecl) return optional ? '' : null;
      const re = new RegExp(`^${name}[ \\t]*=[ \\t]*"([^"\\n]*)"[ \\t]*$`, 'gm');
      const found = [...norm.matchAll(re)];
      return found.length === 1 ? found[0][1] : null;
    };
    const ed25519PublicKey = readStr('MANIFEST_PUBLIC_KEY', { optional: true });
    const rpId = readStr('PASSKEY_RP_ID');
    const origin = readStr('PASSKEY_ORIGIN');
    const credentialId = readStr('PASSKEY_CREDENTIAL_ID');
    const publicKey = readStr('PASSKEY_PUBLIC_KEY');
    if (ed25519PublicKey === null || rpId === null || origin === null || credentialId === null || publicKey === null) {
      return null;
    }
    return {
      ed25519PublicKey,
      passkeyPins: { rpId, origin, credentialId, publicKey },
    };
  }

  function isValidReleaseInt(n) {
    return typeof n === 'number' && Number.isInteger(n) && n >= 1 && n <= MAX_RELEASE;
  }

  function canonicalManifestPayloadV2(release, manifestFiles) {
    if (!isValidReleaseInt(release)) return null;
    if (!Array.isArray(manifestFiles) || manifestFiles.length !== ENGINE_FILE_NAMES.length) return null;
    const pairs = [];
    const seen = new Set();
    for (const f of manifestFiles) {
      if (!f || typeof f !== 'object') return null;
      const { name, sha256 } = f;
      if (typeof name !== 'string' || seen.has(name) || !ENGINE_FILE_NAMES.includes(name)) return null;
      if (typeof sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(sha256)) return null;
      seen.add(name);
      pairs.push([name, sha256]);
    }
    if (seen.size !== ENGINE_FILE_NAMES.length) return null;
    pairs.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
    return ['mlib/engine-manifest-v2', `release:${release}`, ...pairs.map(([k, h]) => `${k}:${h}`)].join('\n');
  }

  async function verifyPasskeyAssertionDetailed(passkeyOrJson, payloadBytes, pins) {
    try {
      const validPins = validatePasskeyPins(pins);
      if (!validPins) return { ok: false, code: 'invalid_pins', reason: 'Pinned passkey parameters are missing or invalid.' };

      let obj = null;
      if (typeof passkeyOrJson === 'string' || passkeyOrJson instanceof Uint8Array) {
        const rawBuf = passkeyOrJson instanceof Uint8Array ? passkeyOrJson : utf8Encoder.encode(passkeyOrJson);
        if (rawBuf.length === 0 || rawBuf.length > MAX_PASSKEY_BYTES) {
          return { ok: false, code: 'assertion_size', reason: 'Passkey assertion exceeds the 4096-byte size limit.' };
        }
        const rawText = utf8FatalDecoder.decode(rawBuf);
        obj = parseStrictJsonObject(rawText, { integerOnlyKeys: new Set(['v']) });
      } else if (passkeyOrJson && typeof passkeyOrJson === 'object' && !Array.isArray(passkeyOrJson)) {
        const serializedLen = utf8Encoder.encode(JSON.stringify(passkeyOrJson)).length;
        if (serializedLen > MAX_PASSKEY_BYTES) {
          return { ok: false, code: 'assertion_size', reason: 'Passkey assertion exceeds the 4096-byte size limit.' };
        }
        obj = passkeyOrJson;
      } else {
        return { ok: false, code: 'not_object', reason: 'Passkey assertion is not a JSON object.' };
      }
      if (!obj) return { ok: false, code: 'malformed_json', reason: 'Passkey assertion JSON is malformed or has duplicate keys.' };

      const keys = Object.keys(obj).sort();
      if (keys.length !== PASSKEY_REQUIRED_KEYS.length) {
        return { ok: false, code: 'keys_mismatch', reason: 'Passkey assertion has unexpected or missing top-level keys.' };
      }
      for (let i = 0; i < keys.length; i += 1) {
        if (keys[i] !== PASSKEY_REQUIRED_KEYS[i]) {
          return { ok: false, code: 'keys_mismatch', reason: 'Passkey assertion has unexpected or missing top-level keys.' };
        }
      }

      if (obj.v !== 1 || obj.alg !== 'ES256') {
        return { ok: false, code: 'alg_or_version', reason: 'Passkey assertion must have v=1 and alg="ES256".' };
      }
      if (typeof obj.credentialId !== 'string' || !decodeStrictBase64Url(obj.credentialId)) {
        return { ok: false, code: 'credential_id_encoding', reason: 'credentialId is not strict unpadded base64url.' };
      }
      if (obj.credentialId !== validPins.credentialId) {
        return { ok: false, code: 'credential_id_mismatch', reason: 'credentialId does not match the pinned credential.' };
      }

      const authData = decodeStrictBase64Url(obj.authenticatorData);
      if (!authData || authData.length < MIN_AUTH_DATA_BYTES || authData.length > MAX_AUTH_DATA_BYTES) {
        return { ok: false, code: 'auth_data_encoding', reason: 'authenticatorData has invalid base64url or out-of-range length.' };
      }
      const flags = authData[32];
      const up = (flags & 0x01) !== 0;
      const uv = (flags & 0x04) !== 0;
      const be = (flags & 0x08) !== 0;
      const bs = (flags & 0x10) !== 0;
      const at = (flags & 0x40) !== 0;
      const ed = (flags & 0x80) !== 0;
      if (!up) return { ok: false, code: 'flags_up', reason: 'Authenticator did not set User Presence (UP) flag.' };
      if (!uv) return { ok: false, code: 'flags_uv', reason: 'Authenticator did not set User Verification (UV) flag (biometric/PIN required).' };
      if (at) return { ok: false, code: 'flags_at', reason: 'Authenticator included Attested Credential Data (AT flag) in an assertion.' };
      if (ed) return { ok: false, code: 'flags_ed', reason: 'Authenticator included Extension Data (ED flag), which our verifiers refuse.' };
      if (bs && !be) return { ok: false, code: 'flags_bs_without_be', reason: 'Authenticator set Backup State (BS) without Backup Eligibility (BE).' };
      if (authData.length !== 37) {
        return {
          ok: false,
          code: 'auth_data_length',
          reason: `authenticatorData was ${authData.length} bytes; our verifiers require exactly 37 bytes.`,
        };
      }

      const expectedRpHash = await sha256Bytes(utf8Encoder.encode(validPins.rpId));
      if (!bytesEqual(authData.subarray(0, 32), expectedRpHash)) {
        return { ok: false, code: 'rp_id_hash', reason: 'authenticatorData rpIdHash does not match the pinned rpId.' };
      }

      const clientDataBuf = decodeStrictBase64Url(obj.clientDataJSON);
      if (!clientDataBuf || clientDataBuf.length === 0 || clientDataBuf.length > MAX_CLIENT_DATA_BYTES) {
        return { ok: false, code: 'client_data_size', reason: 'clientDataJSON is empty, malformed, or over 1024 bytes.' };
      }
      let clientDataText;
      try {
        clientDataText = utf8FatalDecoder.decode(clientDataBuf);
      } catch {
        return { ok: false, code: 'client_data_utf8', reason: 'clientDataJSON is not valid UTF-8.' };
      }
      const clientData = parseStrictJsonObject(clientDataText);
      if (!clientData) {
        return { ok: false, code: 'client_data_json', reason: 'clientDataJSON is invalid JSON or has duplicate keys.' };
      }

      if (clientData.type !== 'webauthn.get') {
        return { ok: false, code: 'client_data_type', reason: `clientDataJSON.type was "${String(clientData.type)}", expected "webauthn.get".` };
      }
      const payloadArr = payloadBytes instanceof Uint8Array ? payloadBytes : utf8Encoder.encode(String(payloadBytes));
      const expectedChallenge = encodeBase64Url(await sha256Bytes(payloadArr));
      if (clientData.challenge !== expectedChallenge) {
        return { ok: false, code: 'challenge_mismatch', reason: 'clientDataJSON.challenge does not match SHA-256 of the payload.' };
      }
      if (clientData.origin !== validPins.origin) {
        return { ok: false, code: 'origin_mismatch', reason: `clientDataJSON.origin was "${String(clientData.origin)}", expected "${validPins.origin}".` };
      }
      if (Object.prototype.hasOwnProperty.call(clientData, 'crossOrigin') && clientData.crossOrigin !== false) {
        return { ok: false, code: 'cross_origin', reason: 'clientDataJSON.crossOrigin is not false.' };
      }
      if (Object.prototype.hasOwnProperty.call(clientData, 'topOrigin')) {
        return { ok: false, code: 'top_origin', reason: 'clientDataJSON included forbidden topOrigin.' };
      }

      const sigBuf = decodeStrictBase64Url(obj.signature);
      if (!sigBuf || sigBuf.length === 0 || sigBuf.length > MAX_SIG_BYTES) {
        return { ok: false, code: 'signature_size', reason: 'Signature is empty, invalid base64url, or over 80 bytes.' };
      }
      const parsedDer = parseStrictDerEcdsa(sigBuf);
      if (!parsedDer) {
        return { ok: false, code: 'der_signature', reason: 'ECDSA signature is not strict minimal DER.' };
      }

      const clientDataHash = await sha256Bytes(clientDataBuf);
      const signedData = new Uint8Array(authData.length + clientDataHash.length);
      signedData.set(authData, 0);
      signedData.set(clientDataHash, authData.length);

      const cryptoKey = await crypto.subtle.importKey(
        'spki',
        validPins.spkiDer,
        { name: 'ECDSA', namedCurve: 'P-256' },
        false,
        ['verify']
      );
      const verified = await crypto.subtle.verify(
        { name: 'ECDSA', hash: 'SHA-256' },
        cryptoKey,
        parsedDer.raw64,
        signedData
      );
      if (!verified) {
        return { ok: false, code: 'crypto_verify', reason: 'WebCrypto ECDSA P-256 signature verification failed.' };
      }
      return { ok: true, code: 'ok', reason: '' };
    } catch (err) {
      return { ok: false, code: 'exception', reason: err && err.message ? err.message : 'Verification error.' };
    }
  }

  async function verifyEd25519V2(sigHex, payloadBytes, ed25519PublicKey) {
    if (typeof ed25519PublicKey !== 'string' || !/^[0-9a-fA-F]{64}$/.test(ed25519PublicKey)) return false;
    if (typeof sigHex !== 'string' || !/^[0-9a-fA-F]{128}$/.test(sigHex)) return false;
    try {
      const spki = hexToBytes(ED25519_SPKI_PREFIX_HEX + ed25519PublicKey.toLowerCase());
      const sig = hexToBytes(sigHex.toLowerCase());
      if (!spki || !sig) return false;
      const pubKey = await crypto.subtle.importKey('spki', spki, { name: 'Ed25519' }, false, ['verify']);
      return await crypto.subtle.verify('Ed25519', pubKey, sig, payloadBytes);
    } catch {
      return false;
    }
  }

  async function verifyManifestV2(manifestOrJson, { ed25519PublicKey = '', passkeyPins = null } = {}) {
    const fail = { valid: false, ed25519Valid: false, passkeyValid: false, release: null, version: null, canonical: null };
    try {
      let manifest = null;
      if (typeof manifestOrJson === 'string' || manifestOrJson instanceof Uint8Array) {
        const rawBuf = manifestOrJson instanceof Uint8Array ? manifestOrJson : utf8Encoder.encode(manifestOrJson);
        const rawText = utf8FatalDecoder.decode(rawBuf);
        manifest = parseStrictJsonObject(rawText, { integerOnlyKeys: new Set(['format', 'release', 'v']) });
      } else if (manifestOrJson && typeof manifestOrJson === 'object' && !Array.isArray(manifestOrJson)) {
        manifest = manifestOrJson;
      }
      if (!manifest || manifest.format !== 2) return fail;
      const canonical = canonicalManifestPayloadV2(manifest.release, manifest.files);
      if (!canonical) return fail;
      const payloadBuf = utf8Encoder.encode(canonical);
      const expectedVersion = (await sha256Hex(payloadBuf)).slice(0, 24);
      if (manifest.version !== expectedVersion) return fail;

      const ed25519Valid =
        Object.prototype.hasOwnProperty.call(manifest, 'signature') &&
        (await verifyEd25519V2(manifest.signature, payloadBuf, ed25519PublicKey));
      const pkDetail = Object.prototype.hasOwnProperty.call(manifest, 'passkey')
        ? await verifyPasskeyAssertionDetailed(manifest.passkey, payloadBuf, passkeyPins)
        : { ok: false };
      const passkeyValid = Boolean(pkDetail.ok);
      return {
        valid: ed25519Valid || passkeyValid,
        ed25519Valid,
        passkeyValid,
        release: manifest.release,
        version: manifest.version,
        canonical,
      };
    } catch {
      return fail;
    }
  }

  function checkPageEnvironment(loc = window.location) {
    let framed = false;
    try {
      framed = window.top !== window.self;
    } catch {
      framed = true;
    }
    if (framed) {
      return { ok: false, code: 'framed' };
    }
    if (typeof navigator !== 'undefined' && navigator.serviceWorker && navigator.serviceWorker.controller) {
      return { ok: false, code: 'service_worker' };
    }
    const protocol = loc.protocol;
    const hostname = (loc.hostname || '').toLowerCase();
    const port = loc.port || '';
    const isGithubPages =
      protocol === 'https:' &&
      port === '' &&
      /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.github\.io$/.test(hostname);
    const isTestLocalhost = ALLOW_LOCALHOST_FOR_TESTS && hostname === 'localhost' && (protocol === 'http:' || protocol === 'https:');
    if (!isGithubPages && !isTestLocalhost) {
      return { ok: false, code: 'wrong_origin', origin: loc.origin || `${protocol}//${hostname}` };
    }
    return {
      ok: true,
      rpId: hostname,
      origin: `${protocol}//${hostname}${port ? `:${port}` : ''}`,
    };
  }

  function isValidReleaseRepo(repo) {
    return typeof repo === 'string' && /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repo) && !repo.includes('..');
  }

  // Pages of every repository in the same account share this web address, and with it the passkey.
  function releaseRepoSharesPageOwner(repo, hostname) {
    return `${String(repo).split('/')[0]}.github.io`.toLowerCase() === String(hostname).toLowerCase();
  }

  function detectInitialLang() {
    const langs = Array.isArray(navigator.languages) && navigator.languages.length ? navigator.languages : [navigator.language || 'en'];
    for (const l of langs) {
      if (typeof l === 'string' && l.toLowerCase().startsWith('da')) return 'da';
    }
    return 'en';
  }

  function detectInitialTheme() {
    try {
      if (window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches) return 'light';
    } catch {}
    return 'dark';
  }

  function applyTheme(theme) {
    const t = theme === 'light' ? 'light' : 'dark';
    document.documentElement.dataset.theme = t;
    return t;
  }

  async function copyText(text) {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      await navigator.clipboard.writeText(text);
      return true;
    }
    return false;
  }

  globalObj.MLibSignShared = Object.freeze({
    RELEASE_REPO,
    LAPTOP_PUBLIC_KEY,
    ALLOW_LOCALHOST_FOR_TESTS,
    ENGINE_FILE_NAMES,
    MAX_FILE_BYTES,
    MAX_RELEASE,
    MAX_PASSKEY_BYTES,
    P256_SPKI_PREFIX_HEX,
    bytesToHex,
    hexToBytes,
    encodeBase64Url,
    decodeStrictBase64Url,
    bytesEqual,
    sha256Bytes,
    sha256Hex,
    formatFingerprint,
    formatFingerprintRows,
    computeEnrolmentFingerprint,
    parseStrictJsonObject,
    parseStrictDerEcdsa,
    validateP256SpkiHex,
    validatePasskeyPins,
    extractEngineRelease,
    extractPinsFromEngineSource,
    canonicalManifestPayloadV2,
    verifyPasskeyAssertionDetailed,
    verifyEd25519V2,
    verifyManifestV2,
    checkPageEnvironment,
    isValidReleaseRepo,
    releaseRepoSharesPageOwner,
    detectInitialLang,
    detectInitialTheme,
    applyTheme,
    copyText,
  });
})(window);
