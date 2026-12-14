'use strict';
// M-Lib release signing page. Reads ONLY #<40 hex commit> from location.hash, downloads the 4 files
// + signed/latest.json from raw.githubusercontent.com (max 1 MB each), computes all hashes and v2
// manifest payload itself, requires fingerprint verification (+ extra checkbox on key change),
// signs with the pinned passkey, self-verifies via WebCrypto + all M-Lib rules, and links to
// GitHub's web editor (no token, no storage, textContent only).
(function initSignPage() {
  const S = window.MLibSignShared;

  const STRINGS = {
    en: {
      pageTitle: 'M-Lib Release Signing',
      releaseHeading: 'Release',
      fpHeading: 'Release fingerprint',
      fpHelp:
        "Compare this fingerprint with the one in the Brain's Telegram message before you sign. A link alone proves nothing (GitHub also serves fork commits under this repo name) — only the fingerprint from the Telegram message counts.",
      filesHeading: 'Files to sign (4)',
      compareLink: (oldSha, newSha) => `Compare on GitHub (${oldSha.slice(0, 7)}...${newSha.slice(0, 7)})`,
      commitLink: (newSha) => `View commit on GitHub (${newSha.slice(0, 7)})`,
      laptopRemovedNotice: 'Notice: the laptop key is removed in this release.',
      pinWarnTitle: 'WARNING: Signing keys changed!',
      pinWarnDetails: (changed) => `Changed pins: ${changed.join(', ')}. Only proceed if you intentionally planned a key change.`,
      pinWarnCheck: 'I checked the key changes and want to sign this release',
      fpCheckLabel: 'The fingerprint is the same',
      signBtn: 'Sign release with passkey',
      outputHeading: 'Signed manifest.passkey.json',
      outputHelp:
        'Verified locally with WebCrypto and all M-Lib rules. Save it to GitHub with your own login, or copy the JSON as a fallback.',
      saveGithub: 'Save to GitHub',
      copyBtn: 'Copy JSON',
      copied: 'Copied JSON to clipboard.',
      copyFailed: 'Could not copy automatically — select the text below manually.',
      themeDark: 'Dark',
      themeLight: 'Light',
      loading: 'Downloading release files from GitHub...',
      signing: 'Confirm with your passkey when prompted...',
      signedOk: 'Release signed and verified against every M-Lib rule.',
      errAddressChanged: 'The address changed. Nothing was saved.',
      errFramed: 'Refused: this page cannot run inside a frame.',
      errServiceWorker:
        'Refused: a service worker is controlling this site, which could change the signing page. Clear site data for this host and report this before signing.',
      errWrongOrigin: (origin) =>
        `Refused: this page only runs on https://<org>.github.io/ (got ${origin}).`,
      errRepoSameOwner: 'Refused: the release repository must belong to another GitHub account than this page.',
      errRepoUnconfigured: 'Refused: RELEASE_REPO is not configured in shared.js.',
      errBadCommit: 'Refused: address must end with #<40 lowercase hex commit SHA>.',
      errNoWebAuthn: 'Refused: this browser does not support WebAuthn passkeys.',
      errFetchFailed: (file, detail) => `Refused: could not download ${file} from GitHub (${detail}).`,
      errFileTooLarge: (file) => `Refused: ${file} exceeds the 1 MB size limit.`,
      errLatestInvalid: 'Refused: signed/latest.json is missing or invalid.',
      errBadRelease: 'Refused: ENGINE_RELEASE is missing or invalid in mlib_engine.py.',
      errReleaseJump: (oldRel, newRel) => `Refused: the release number jumps from ${oldRel} to ${newRel}. A far too high number can never be taken back.`,
      errReleaseNotHigher: (oldRel, newRel) =>
        `Refused: release ${newRel} is not higher than the last signed release (${oldRel}).`,
      errPinsMissing: 'Refused: required passkey pins are missing or invalid.',
      errRpIdMismatch: (pinRp, host) =>
        `Refused: pinned rpId (${pinRp}) does not match this host (${host}).`,
      errVerifyFailed: (code, reason) =>
        `Refused: signature failed M-Lib rule "${code}" (${reason}).`,
      errSignFailed: (msg) => `Signing did not finish: ${msg}`,
      bytesLabel: (n) => `${n.toLocaleString('en-US')} bytes`,
    },
    da: {
      pageTitle: 'M-Lib Udgivelsessignering',
      releaseHeading: 'Udgivelse',
      fpHeading: 'Udgivelses-fingeraftryk',
      fpHelp:
        'Sammenlign dette fingeraftryk med det i Hjernens Telegram-besked, før du signerer. Et link alene beviser intet (GitHub viser også fork-commits under dette repo-navn) — kun fingeraftrykket fra Telegram-beskeden tæller.',
      filesHeading: 'Filer der signeres (4)',
      compareLink: (oldSha, newSha) => `Sammenlign på GitHub (${oldSha.slice(0, 7)}...${newSha.slice(0, 7)})`,
      commitLink: (newSha) => `Vis commit på GitHub (${newSha.slice(0, 7)})`,
      laptopRemovedNotice: 'Bemærk: laptop-nøglen er fjernet i denne udgivelse.',
      pinWarnTitle: 'ADVARSEL: Signeringsnøgler er ændret!',
      pinWarnDetails: (changed) => `Ændrede pins: ${changed.join(', ')}. Fortsæt kun hvis nøgleændringen er planlagt.`,
      pinWarnCheck: 'Jeg har tjekket nøgleændringen og vil signere denne udgivelse',
      fpCheckLabel: 'Fingeraftrykket er det samme',
      signBtn: 'Signér udgivelse med passkey',
      outputHeading: 'Signeret manifest.passkey.json',
      outputHelp:
        'Verificeret lokalt med WebCrypto og alle M-Libs regler. Gem den på GitHub med dit eget login, eller kopiér JSON som backup.',
      saveGithub: 'Gem på GitHub',
      copyBtn: 'Kopiér JSON',
      copied: 'JSON kopieret til udklipsholder.',
      copyFailed: 'Kunne ikke kopiere automatisk — markér teksten herunder manuelt.',
      themeDark: 'Mørk',
      themeLight: 'Lys',
      loading: 'Henter udgivelsesfiler fra GitHub...',
      signing: 'Bekræft med din passkey når telefonen spørger...',
      signedOk: 'Udgivelsen er signeret og godkendt efter alle M-Libs regler.',
      errAddressChanged: 'Adressen ændrede sig. Intet blev gemt.',
      errFramed: 'Afvist: denne side må ikke køre i en ramme (frame).',
      errServiceWorker:
        'Afvist: en service worker styrer dette websted og kan ændre signeringssiden. Ryd webstedsdata for denne vært og giv besked før du signerer.',
      errWrongOrigin: (origin) =>
        `Afvist: denne side kører kun på https://<org>.github.io/ (fik ${origin}).`,
      errRepoSameOwner: 'Afvist: udgivelses-repoet skal ligge på en anden GitHub-konto end denne side.',
      errRepoUnconfigured: 'Afvist: RELEASE_REPO er ikke sat op i shared.js.',
      errBadCommit: 'Afvist: adressen skal slutte med #<40 små hex-tegn commit SHA>.',
      errNoWebAuthn: 'Afvist: denne browser understøtter ikke WebAuthn-passkeys.',
      errFetchFailed: (file, detail) => `Afvist: kunne ikke hente ${file} fra GitHub (${detail}).`,
      errFileTooLarge: (file) => `Afvist: ${file} er større end grænsen på 1 MB.`,
      errLatestInvalid: 'Afvist: signed/latest.json mangler eller er ugyldig.',
      errBadRelease: 'Afvist: ENGINE_RELEASE mangler eller er ugyldig i mlib_engine.py.',
      errReleaseJump: (oldRel, newRel) => `Afvist: udgivelsesnummeret springer fra ${oldRel} til ${newRel}. Et alt for højt nummer kan aldrig tages tilbage.`,
      errReleaseNotHigher: (oldRel, newRel) =>
        `Afvist: udgivelse ${newRel} er ikke højere end den senest signerede udgivelse (${oldRel}).`,
      errPinsMissing: 'Afvist: påkrævede passkey-pins mangler eller er ugyldige.',
      errRpIdMismatch: (pinRp, host) =>
        `Afvist: pinnet rpId (${pinRp}) matcher ikke denne vært (${host}).`,
      errVerifyFailed: (code, reason) =>
        `Afvist: signaturen fejlede M-Lib-reglen "${code}" (${reason}).`,
      errSignFailed: (msg) => `Signeringen blev ikke fuldført: ${msg}`,
      bytesLabel: (n) => `${n.toLocaleString('da-DK')} bytes`,
    },
  };

  let lang = S.detectInitialLang();
  let theme = S.applyTheme(S.detectInitialTheme());
  let env = null;
  let lastBanner = null;
  let state = null;
  let signedJsonText = '';
  let loadSeq = 0;

  const els = {
    pageTitle: document.getElementById('page-title'),
    langBtn: document.getElementById('lang-btn'),
    themeBtn: document.getElementById('theme-btn'),
    statusBanner: document.getElementById('status-banner'),
    summaryCard: document.getElementById('summary-card'),
    releaseHeading: document.getElementById('release-heading'),
    releaseValue: document.getElementById('release-value'),
    fpHeading: document.getElementById('fp-heading'),
    fpHelp: document.getElementById('fp-help'),
    fpValue: document.getElementById('fingerprint-value'),
    compareLink: document.getElementById('compare-link'),
    laptopRemovedNotice: document.getElementById('laptop-removed-notice'),
    pinWarningCard: document.getElementById('pin-warning-card'),
    pinWarningTitle: document.getElementById('pin-warning-title'),
    pinWarningDetails: document.getElementById('pin-warning-details'),
    pinChangeCheckbox: document.getElementById('pin-change-checkbox'),
    pinChangeLabel: document.getElementById('pin-change-label'),
    filesCard: document.getElementById('files-card'),
    filesHeading: document.getElementById('files-heading'),
    fileList: document.getElementById('file-list'),
    actionCard: document.getElementById('action-card'),
    fpCheckbox: document.getElementById('fingerprint-checkbox'),
    fpCheckLabel: document.getElementById('fingerprint-check-label'),
    signBtn: document.getElementById('sign-btn'),
    outputCard: document.getElementById('output-card'),
    outputHeading: document.getElementById('output-heading'),
    outputHelp: document.getElementById('output-help'),
    saveGithubBtn: document.getElementById('save-github-btn'),
    copyBtn: document.getElementById('copy-btn'),
    signatureJson: document.getElementById('signature-json'),
  };

  function t() {
    return STRINGS[lang];
  }

  function showBanner(kind, renderFn) {
    lastBanner = { kind, renderFn };
    els.statusBanner.className = `alert alert-${kind}`;
    els.statusBanner.textContent = renderFn(t());
    els.statusBanner.classList.remove('hidden');
  }

  function hideBanner() {
    lastBanner = null;
    els.statusBanner.classList.add('hidden');
  }

  function updateSignButtonState() {
    if (!state) {
      els.signBtn.disabled = true;
      return;
    }
    const fpOk = els.fpCheckbox.checked;
    const pinOk = state.changedPins.length === 0 || els.pinChangeCheckbox.checked;
    els.signBtn.disabled = !(fpOk && pinOk);
  }

  function renderFileList() {
    els.fileList.textContent = '';
    if (!state) return;
    const d = t();
    for (const f of state.manifestFiles) {
      const li = document.createElement('li');
      li.className = 'file-item';
      const head = document.createElement('div');
      head.className = 'file-head';
      const nameSpan = document.createElement('span');
      nameSpan.textContent = f.name;
      const sizeSpan = document.createElement('span');
      sizeSpan.textContent = d.bytesLabel(f.size);
      head.appendChild(nameSpan);
      head.appendChild(sizeSpan);
      const hashDiv = document.createElement('div');
      hashDiv.className = 'file-hash';
      hashDiv.textContent = f.sha256;
      li.appendChild(head);
      li.appendChild(hashDiv);
      els.fileList.appendChild(li);
    }
  }

  function renderText() {
    const d = t();
    document.documentElement.lang = lang;
    document.title = d.pageTitle;
    els.pageTitle.textContent = d.pageTitle;
    els.langBtn.textContent = lang === 'en' ? 'DA' : 'EN';
    els.themeBtn.textContent = theme === 'dark' ? d.themeLight : d.themeDark;
    els.releaseHeading.textContent = d.releaseHeading;
    els.fpHeading.textContent = d.fpHeading;
    els.fpHelp.textContent = d.fpHelp;
    els.filesHeading.textContent = d.filesHeading;
    els.laptopRemovedNotice.textContent = d.laptopRemovedNotice;
    els.pinWarningTitle.textContent = d.pinWarnTitle;
    els.pinChangeLabel.textContent = d.pinWarnCheck;
    els.fpCheckLabel.textContent = d.fpCheckLabel;
    els.signBtn.textContent = d.signBtn;
    els.outputHeading.textContent = d.outputHeading;
    els.outputHelp.textContent = d.outputHelp;
    els.saveGithubBtn.textContent = d.saveGithub;
    els.copyBtn.textContent = d.copyBtn;

    if (lastBanner) {
      els.statusBanner.textContent = lastBanner.renderFn(d);
    }
    if (state) {
      els.releaseValue.textContent = `${state.oldRelease} \u2192 ${state.newRelease}`;
      els.fpValue.textContent = S.formatFingerprintRows(state.version, 3);
      if (state.lastCommit) {
        els.compareLink.textContent = d.compareLink(state.lastCommit, state.commit);
      } else {
        els.compareLink.textContent = d.commitLink(state.commit);
      }
      if (state.changedPins.length > 0) {
        els.pinWarningDetails.textContent = d.pinWarnDetails(state.changedPins);
      }
      renderFileList();
    }
  }

  async function fetchCappedBytes(url, fileLabel) {
    let resp;
    try {
      resp = await fetch(url, {
        method: 'GET',
        credentials: 'omit',
        cache: 'no-store',
        redirect: 'error',
      });
    } catch (err) {
      const msg = err && err.message ? err.message : 'network error';
      throw { type: 'fetch', file: fileLabel, detail: msg };
    }
    if (!resp.ok) {
      throw { type: 'fetch', file: fileLabel, detail: `HTTP ${resp.status}` };
    }
    const clHeader = resp.headers.get('content-length');
    if (clHeader !== null && /^\d+$/.test(clHeader.trim())) {
      if (Number(clHeader.trim()) > S.MAX_FILE_BYTES) {
        throw { type: 'size', file: fileLabel };
      }
    }
    if (resp.body && typeof resp.body.getReader === 'function') {
      const reader = resp.body.getReader();
      const chunks = [];
      let total = 0;
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value) {
          total += value.byteLength;
          if (total > S.MAX_FILE_BYTES) {
            try {
              await reader.cancel();
            } catch {}
            throw { type: 'size', file: fileLabel };
          }
          chunks.push(value);
        }
      }
      const out = new Uint8Array(total);
      let offset = 0;
      for (const c of chunks) {
        out.set(c, offset);
        offset += c.byteLength;
      }
      return out;
    }
    const buf = new Uint8Array(await resp.arrayBuffer());
    if (buf.byteLength > S.MAX_FILE_BYTES) {
      throw { type: 'size', file: fileLabel };
    }
    return buf;
  }

  function validateLatestJson(rawBytes) {
    let text;
    try {
      text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(rawBytes);
    } catch {
      return null;
    }
    const obj = S.parseStrictJsonObject(text, { integerOnlyKeys: new Set(['v', 'release']) });
    if (!obj || obj.v !== 1) return null;
    if (typeof obj.release !== 'number' || !Number.isInteger(obj.release) || obj.release < 1 || obj.release > S.MAX_RELEASE) {
      return null;
    }
    const commit = typeof obj.commit === 'string' ? obj.commit : '';
    if (commit !== '' && !/^[0-9a-f]{40}$/.test(commit)) return null;
    if (!obj.pins || typeof obj.pins !== 'object') return null;
    const edKey = typeof obj.pins.ed25519PublicKey === 'string' ? obj.pins.ed25519PublicKey : null;
    if (edKey === null || (edKey !== '' && !/^[0-9a-fA-F]{64}$/.test(edKey))) return null;
    const validPk = S.validatePasskeyPins(obj.pins.passkeyPins);
    if (!validPk) return null;
    return {
      release: obj.release,
      commit,
      pins: {
        ed25519PublicKey: edKey,
        passkeyPins: {
          rpId: validPk.rpId,
          origin: validPk.origin,
          credentialId: validPk.credentialId,
          publicKey: validPk.publicKey,
        },
      },
    };
  }

  function assessPinChanges(signingPasskeyPins, newPins) {
    const changed = [];
    let laptopRemoved = false;
    const newLaptop = (newPins.ed25519PublicKey || '').toLowerCase();
    // Always compare MANIFEST_PUBLIC_KEY against our hardcoded LAPTOP_PUBLIC_KEY constant
    // (never trust signed/latest.json for this, because a repo writer controls both).
    if (newLaptop === '') {
      laptopRemoved = true;
    } else if (newLaptop !== S.LAPTOP_PUBLIC_KEY.toLowerCase()) {
      changed.push('MANIFEST_PUBLIC_KEY');
    }
    // New file's passkey pins must exactly match the passkey pins the owner is signing with.
    for (const [k, label] of [
      ['rpId', 'PASSKEY_RP_ID'],
      ['origin', 'PASSKEY_ORIGIN'],
      ['credentialId', 'PASSKEY_CREDENTIAL_ID'],
      ['publicKey', 'PASSKEY_PUBLIC_KEY'],
    ]) {
      const a = k === 'publicKey' ? signingPasskeyPins[k].toLowerCase() : signingPasskeyPins[k];
      const b = k === 'publicKey' ? newPins.passkeyPins[k].toLowerCase() : newPins.passkeyPins[k];
      if (a !== b) changed.push(label);
    }
    return { changed, laptopRemoved };
  }

  function resetUiState() {
    state = null;
    signedJsonText = '';
    els.fpCheckbox.checked = false;
    els.pinChangeCheckbox.checked = false;
    els.signBtn.disabled = true;
    els.summaryCard.classList.add('hidden');
    els.laptopRemovedNotice.classList.add('hidden');
    els.pinWarningCard.classList.add('hidden');
    els.filesCard.classList.add('hidden');
    els.actionCard.classList.add('hidden');
    els.outputCard.classList.add('hidden');
    els.compareLink.classList.add('hidden');
    els.fileList.textContent = '';
    els.signatureJson.textContent = '';
  }

  async function loadCommit(commit, seq) {
    showBanner('warn', (d) => d.loading);
    const base = `https://raw.githubusercontent.com/${S.RELEASE_REPO}/${commit}`;
    const downloaded = {};
    let latestBytes;
    try {
      for (const name of S.ENGINE_FILE_NAMES) {
        downloaded[name] = await fetchCappedBytes(`${base}/${name}`, name);
        if (seq !== loadSeq) return;
      }
      latestBytes = await fetchCappedBytes(`${base}/signed/latest.json`, 'signed/latest.json');
      if (seq !== loadSeq) return;
    } catch (err) {
      if (seq !== loadSeq) return;
      if (err && err.type === 'size') {
        showBanner('danger', (d) => d.errFileTooLarge(err.file));
      } else if (err && err.type === 'fetch') {
        showBanner('danger', (d) => d.errFetchFailed(err.file, err.detail));
      } else {
        showBanner('danger', (d) => d.errFetchFailed('release', String(err)));
      }
      return;
    }

    const latest = validateLatestJson(latestBytes);
    if (!latest) {
      showBanner('danger', (d) => d.errLatestInvalid);
      return;
    }

    let engineSource;
    try {
      engineSource = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(downloaded['mlib_engine.py']);
    } catch {
      showBanner('danger', (d) => d.errBadRelease);
      return;
    }

    const newRelease = S.extractEngineRelease(engineSource);
    if (newRelease === null) {
      showBanner('danger', (d) => d.errBadRelease);
      return;
    }
    if (newRelease > latest.release + 10) {
      showBanner('danger', (d) => d.errReleaseJump(latest.release, newRelease));
      return;
    }
    if (newRelease <= latest.release) {
      showBanner('danger', (d) => d.errReleaseNotHigher(latest.release, newRelease));
      return;
    }

    const newPins = S.extractPinsFromEngineSource(engineSource);
    if (!newPins || !S.validatePasskeyPins(newPins.passkeyPins)) {
      showBanner('danger', (d) => d.errPinsMissing);
      return;
    }
    if (newPins.ed25519PublicKey !== '' && !/^[0-9a-fA-F]{64}$/.test(newPins.ed25519PublicKey)) {
      showBanner('danger', (d) => d.errPinsMissing);
      return;
    }

    // Signing key must belong to this host (rpId === location.hostname)
    const signingPins = latest.pins.passkeyPins;
    if (signingPins.rpId !== env.rpId) {
      showBanner('danger', (d) => d.errRpIdMismatch(signingPins.rpId, env.rpId));
      return;
    }

    const manifestFiles = [];
    for (const name of [...S.ENGINE_FILE_NAMES].sort()) {
      const buf = downloaded[name];
      manifestFiles.push({ name, sha256: await S.sha256Hex(buf), size: buf.byteLength });
    }
    if (seq !== loadSeq) return;
    const canonicalV2 = S.canonicalManifestPayloadV2(newRelease, manifestFiles);
    if (!canonicalV2) {
      showBanner('danger', (d) => d.errBadRelease);
      return;
    }
    const payloadV2Bytes = new TextEncoder().encode(canonicalV2);
    const version = (await S.sha256Hex(payloadV2Bytes)).slice(0, 24);
    if (seq !== loadSeq) return;
    const { changed: changedPins, laptopRemoved } = assessPinChanges(signingPins, newPins);

    state = {
      commit,
      lastCommit: latest.commit,
      oldRelease: latest.release,
      newRelease,
      manifestFiles,
      canonicalV2,
      payloadV2Bytes,
      version,
      signingPins,
      changedPins,
      laptopRemoved,
    };

    hideBanner();
    els.summaryCard.classList.remove('hidden');
    els.filesCard.classList.remove('hidden');
    els.actionCard.classList.remove('hidden');

    if (state.lastCommit) {
      els.compareLink.href = `https://github.com/${S.RELEASE_REPO}/compare/${state.lastCommit}...${state.commit}`;
    } else {
      els.compareLink.href = `https://github.com/${S.RELEASE_REPO}/commit/${state.commit}`;
    }
    els.compareLink.classList.remove('hidden');

    if (laptopRemoved) {
      els.laptopRemovedNotice.classList.remove('hidden');
    } else {
      els.laptopRemovedNotice.classList.add('hidden');
    }

    if (changedPins.length > 0) {
      els.pinWarningCard.classList.remove('hidden');
    } else {
      els.pinWarningCard.classList.add('hidden');
    }

    renderText();
    updateSignButtonState();
  }

  function loadFromCurrentHash() {
    loadSeq += 1;
    const seq = loadSeq;
    resetUiState();
    const hashMatch = /^#([0-9a-f]{40})$/.exec(window.location.hash || '');
    if (!hashMatch) {
      showBanner('danger', (d) => d.errBadCommit);
      return;
    }
    loadCommit(hashMatch[1], seq);
  }

  async function signRelease() {
    const snap = state;
    const snapSeq = loadSeq;
    if (!snap || els.signBtn.disabled) return;
    els.signBtn.disabled = true;
    els.outputCard.classList.add('hidden');
    showBanner('warn', (d) => d.signing);

    const credIdBytes = S.decodeStrictBase64Url(snap.signingPins.credentialId);
    const challengeBytes = await S.sha256Bytes(snap.payloadV2Bytes);
    if (loadSeq !== snapSeq || state !== snap) {
      showBanner('warn', (d) => d.errAddressChanged);
      return;
    }

    let assertion;
    try {
      assertion = await navigator.credentials.get({
        publicKey: {
          challenge: challengeBytes,
          rpId: env.rpId,
          allowCredentials: [{ type: 'public-key', id: credIdBytes }],
          userVerification: 'required',
          timeout: 120000,
        },
      });
    } catch (err) {
      if (loadSeq !== snapSeq || state !== snap) {
        showBanner('warn', (d) => d.errAddressChanged);
        return;
      }
      updateSignButtonState();
      const msg = err && err.message ? err.message : String(err);
      showBanner('danger', (d) => d.errSignFailed(msg));
      return;
    }

    if (loadSeq !== snapSeq || state !== snap) {
      showBanner('warn', (d) => d.errAddressChanged);
      return;
    }

    if (!assertion || !assertion.response) {
      updateSignButtonState();
      showBanner('danger', (d) => d.errSignFailed('empty WebAuthn response'));
      return;
    }

    const resp = assertion.response;
    const assertionObj = {
      v: 1,
      alg: 'ES256',
      credentialId: S.encodeBase64Url(new Uint8Array(assertion.rawId)),
      authenticatorData: S.encodeBase64Url(new Uint8Array(resp.authenticatorData)),
      clientDataJSON: S.encodeBase64Url(new Uint8Array(resp.clientDataJSON)),
      signature: S.encodeBase64Url(new Uint8Array(resp.signature)),
    };

    const check = await S.verifyPasskeyAssertionDetailed(assertionObj, snap.payloadV2Bytes, snap.signingPins);
    if (loadSeq !== snapSeq || state !== snap) {
      showBanner('warn', (d) => d.errAddressChanged);
      return;
    }
    if (!check.ok) {
      updateSignButtonState();
      showBanner('danger', (d) => d.errVerifyFailed(check.code, check.reason));
      return;
    }

    signedJsonText = JSON.stringify(assertionObj, null, 2) + '\n';
    const saveFilename = `signed/${snap.version}/manifest.passkey.json`;
    const saveUrl =
      `https://github.com/${S.RELEASE_REPO}/new/main?filename=${encodeURIComponent(saveFilename)}&value=${encodeURIComponent(signedJsonText)}`;

    els.saveGithubBtn.href = saveUrl;
    els.signatureJson.textContent = signedJsonText;
    els.outputCard.classList.remove('hidden');
    showBanner('ok', (d) => d.signedOk);
    updateSignButtonState();
  }

  els.langBtn.addEventListener('click', () => {
    lang = lang === 'en' ? 'da' : 'en';
    renderText();
  });

  els.themeBtn.addEventListener('click', () => {
    theme = S.applyTheme(theme === 'dark' ? 'light' : 'dark');
    renderText();
  });

  els.fpCheckbox.addEventListener('change', updateSignButtonState);
  els.pinChangeCheckbox.addEventListener('change', updateSignButtonState);
  els.signBtn.addEventListener('click', () => {
    signRelease();
  });

  els.copyBtn.addEventListener('click', async () => {
    if (!signedJsonText) return;
    try {
      const ok = await S.copyText(signedJsonText);
      showBanner(ok ? 'ok' : 'warn', (d) => (ok ? d.copied : d.copyFailed));
    } catch {
      showBanner('warn', (d) => d.copyFailed);
    }
  });

  // Boot checks
  env = S.checkPageEnvironment();
  renderText();
  if (!env.ok) {
    if (env.code === 'framed') {
      showBanner('danger', (d) => d.errFramed);
    } else if (env.code === 'service_worker') {
      showBanner('danger', (d) => d.errServiceWorker);
    } else {
      showBanner('danger', (d) => d.errWrongOrigin(env.origin));
    }
    return;
  }
  if (!S.isValidReleaseRepo(S.RELEASE_REPO)) {
    showBanner('danger', (d) => d.errRepoUnconfigured);
    return;
  }
  if (S.releaseRepoSharesPageOwner(S.RELEASE_REPO, window.location.hostname)) {
    showBanner('danger', (d) => d.errRepoSameOwner);
    return;
  }
  if (!navigator.credentials || typeof navigator.credentials.get !== 'function') {
    showBanner('danger', (d) => d.errNoWebAuthn);
    return;
  }
  window.addEventListener('hashchange', loadFromCurrentHash);
  loadFromCurrentHash();
})();
