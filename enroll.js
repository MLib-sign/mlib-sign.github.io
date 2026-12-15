'use strict';
// M-Lib passkey enrolment page (used once). Creates an ES256 resident passkey with UV required,
// immediately tests it against all M-Lib verifier rules + WebCrypto, and outputs a copyable block
// plus a 24-hex fingerprint. Zero storage, zero network, textContent only.
(function initEnrollPage() {
  const S = window.MLibSignShared;

  const STRINGS = {
    en: {
      pageTitle: 'M-Lib Passkey Enrolment',
      introHeading: 'Create release-signing passkey',
      introText:
        'Use this page once on your signing phone. It creates a passkey locked to this GitHub Pages host and immediately runs a test signature to verify that your phone meets every M-Lib security rule.',
      hostLabel: (rpId) => `Signing host (rpId): ${rpId}`,
      enrollBtn: 'Create passkey and test',
      retryTestBtn: 'Tap to finish test signature',
      fpHeading: 'Enrolment fingerprint',
      fpHelp:
        'Send the JSON block below, then read out this fingerprint separately (for example over voice or another channel). Write it on paper and check the paper against the screen before you close this page: it is shown only here.',
      jsonHeading: 'Enrolment block (JSON)',
      copyBtn: 'Copy enrolment block',
      copied: 'Copied to clipboard.',
      copyFailed: 'Could not copy automatically — select the text below manually.',
      startAgainLink: 'Start again',
      startAgainQuestion:
        'Start again? Creating another passkey replaces the enrolment block shown above.',
      startAgainYes: 'Yes, start again',
      startAgainNo: 'Cancel',
      themeDark: 'Dark',
      themeLight: 'Light',
      errFramed: 'Refused: this page cannot run inside a frame.',
      errServiceWorker:
        'Refused: a service worker is controlling this site, which could change the signing page. Clear site data for this host and report this before signing.',
      errWrongOrigin: (origin) =>
        `Refused: this page only runs on https://<org>.github.io/ (got ${origin}).`,
      errNoWebAuthn: 'Refused: this browser does not support WebAuthn passkeys.',
      stepCreating: 'Step 1 of 2: create your passkey when prompted...',
      stepTesting: 'Step 2 of 2: confirm the test signature when prompted...',
      tapForTest: 'Passkey created. Tap the button below to complete the test signature.',
      errAlg: (alg) => `Refused: passkey algorithm was ${alg}, expected ES256 (-7).`,
      errSpkiMissing: 'Refused: browser did not return the passkey public key (getPublicKey()).',
      errSpkiInvalid: (len) =>
        `Refused: passkey public key is not a valid 91-byte P-256 SPKI key (got ${len} bytes).`,
      errTestFailed: (code, reason) =>
        `Refused: your phone broke rule "${code}" during the test signature (${reason}). Do not pin this passkey.`,
      errCancelled: (msg) => `Enrolment did not finish: ${msg}`,
      okDone: 'Passkey created and verified against every M-Lib rule. Copy the block, read out the fingerprint separately, and write it on paper before you close this page.',
    },
    da: {
      pageTitle: 'M-Lib Passkey-tilmelding',
      introHeading: 'Opret passkey til udgivelsessignering',
      introText:
        'Brug denne side én gang på din signeringstelefon. Den opretter en passkey låst til denne GitHub Pages-vært og laver straks en testsignatur for at tjekke, at telefonen overholder alle M-Libs sikkerhedsregler.',
      hostLabel: (rpId) => `Signeringsvært (rpId): ${rpId}`,
      enrollBtn: 'Opret passkey og test',
      retryTestBtn: 'Tryk for at fuldføre testsignatur',
      fpHeading: 'Tilmeldings-fingeraftryk',
      fpHelp:
        'Send JSON-blokken herunder, og læs dette fingeraftryk op separat (for eksempel over tale eller en anden kanal). Skriv det på papir, og tjek papiret mod skærmen, før du lukker siden: det vises kun her.',
      jsonHeading: 'Tilmeldingsblok (JSON)',
      copyBtn: 'Kopiér tilmeldingsblok',
      copied: 'Kopieret til udklipsholder.',
      copyFailed: 'Kunne ikke kopiere automatisk — markér teksten herunder manuelt.',
      startAgainLink: 'Start forfra',
      startAgainQuestion:
        'Start forfra? En ny passkey erstatter den tilmeldingsblok, der vises herover.',
      startAgainYes: 'Ja, start forfra',
      startAgainNo: 'Annullér',
      themeDark: 'Mørk',
      themeLight: 'Lys',
      errFramed: 'Afvist: denne side må ikke køre i en ramme (frame).',
      errServiceWorker:
        'Afvist: en service worker styrer dette websted og kan ændre signeringssiden. Ryd webstedsdata for denne vært og giv besked før du signerer.',
      errWrongOrigin: (origin) =>
        `Afvist: denne side kører kun på https://<org>.github.io/ (fik ${origin}).`,
      errNoWebAuthn: 'Afvist: denne browser understøtter ikke WebAuthn-passkeys.',
      stepCreating: 'Trin 1 af 2: opret din passkey når telefonen spørger...',
      stepTesting: 'Trin 2 af 2: bekræft testsignaturen når telefonen spørger...',
      tapForTest: 'Passkey oprettet. Tryk på knappen herunder for at fuldføre testsignaturen.',
      errAlg: (alg) => `Afvist: passkey-algoritmen var ${alg}, forventede ES256 (-7).`,
      errSpkiMissing: 'Afvist: browseren returnerede ikke den offentlige nøgle (getPublicKey()).',
      errSpkiInvalid: (len) =>
        `Afvist: den offentlige nøgle er ikke en gyldig 91-byte P-256 SPKI-nøgle (fik ${len} bytes).`,
      errTestFailed: (code, reason) =>
        `Afvist: din telefon brød reglen "${code}" under testsignaturen (${reason}). Pin ikke denne passkey.`,
      errCancelled: (msg) => `Tilmeldingen blev ikke fuldført: ${msg}`,
      okDone: 'Passkey oprettet og godkendt efter alle M-Libs regler. Kopiér blokken, læs fingeraftrykket op separat, og skriv det på papir, før du lukker siden.',
    },
  };

  let lang = S.detectInitialLang();
  let theme = S.applyTheme(S.detectInitialTheme());
  let env = null;
  let pendingCred = null;
  let lastBanner = null;
  let completedBlockText = '';
  let completedFingerprint = '';
  let hasUncopiedBlock = false;

  const els = {
    pageTitle: document.getElementById('page-title'),
    langBtn: document.getElementById('lang-btn'),
    themeBtn: document.getElementById('theme-btn'),
    statusBanner: document.getElementById('status-banner'),
    introHeading: document.getElementById('intro-heading'),
    introText: document.getElementById('intro-text'),
    hostInfo: document.getElementById('host-info'),
    enrollBtn: document.getElementById('enroll-btn'),
    retryTestBtn: document.getElementById('retry-test-btn'),
    resultCard: document.getElementById('result-card'),
    fpHeading: document.getElementById('fp-heading'),
    fpHelp: document.getElementById('fp-help'),
    fpValue: document.getElementById('fingerprint-value'),
    jsonHeading: document.getElementById('json-heading'),
    copyBtn: document.getElementById('copy-btn'),
    enrolmentJson: document.getElementById('enrolment-json'),
    startAgainLink: document.getElementById('start-again-link'),
    startAgainConfirm: document.getElementById('start-again-confirm'),
    startAgainQuestion: document.getElementById('start-again-question'),
    startAgainYes: document.getElementById('start-again-yes'),
    startAgainNo: document.getElementById('start-again-no'),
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

  function renderText() {
    const d = t();
    document.documentElement.lang = lang;
    document.title = d.pageTitle;
    els.pageTitle.textContent = d.pageTitle;
    els.langBtn.textContent = lang === 'en' ? 'DA' : 'EN';
    els.themeBtn.textContent = theme === 'dark' ? d.themeLight : d.themeDark;
    els.introHeading.textContent = d.introHeading;
    els.introText.textContent = d.introText;
    els.hostInfo.textContent = env && env.ok ? d.hostLabel(env.rpId) : '';
    els.enrollBtn.textContent = d.enrollBtn;
    els.retryTestBtn.textContent = d.retryTestBtn;
    els.fpHeading.textContent = d.fpHeading;
    els.fpHelp.textContent = d.fpHelp;
    els.jsonHeading.textContent = d.jsonHeading;
    els.copyBtn.textContent = d.copyBtn;
    els.startAgainLink.textContent = d.startAgainLink;
    els.startAgainQuestion.textContent = d.startAgainQuestion;
    els.startAgainYes.textContent = d.startAgainYes;
    els.startAgainNo.textContent = d.startAgainNo;
    if (lastBanner) {
      els.statusBanner.textContent = lastBanner.renderFn(d);
    }
    if (completedFingerprint) {
      els.fpValue.textContent = S.formatFingerprintRows(completedFingerprint, 3);
      els.enrolmentJson.textContent = completedBlockText;
    }
  }

  async function runTestSignature(credInfo) {
    showBanner('warn', (d) => d.stepTesting);
    els.enrollBtn.disabled = true;
    els.retryTestBtn.disabled = true;

    const nonceBytes = new Uint8Array(32);
    crypto.getRandomValues(nonceBytes);
    const testNonce = S.bytesToHex(nonceBytes);
    const testPayloadText = `mlib-passkey-test-v1\n${testNonce}`;
    const testPayloadBytes = new TextEncoder().encode(testPayloadText);
    const challengeBytes = await S.sha256Bytes(testPayloadBytes);

    let assertion;
    try {
      assertion = await navigator.credentials.get({
        publicKey: {
          challenge: challengeBytes,
          rpId: env.rpId,
          allowCredentials: [{ type: 'public-key', id: credInfo.rawId }],
          userVerification: 'required',
          timeout: 120000,
        },
      });
    } catch (err) {
      if (err && err.name === 'NotAllowedError') {
        pendingCred = credInfo;
        els.retryTestBtn.classList.remove('hidden');
        els.retryTestBtn.disabled = false;
        showBanner('warn', (d) => d.tapForTest);
        return;
      }
      els.enrollBtn.disabled = false;
      const msg = err && err.message ? err.message : String(err);
      showBanner('danger', (d) => d.errCancelled(msg));
      return;
    }

    if (!assertion || !assertion.response) {
      els.enrollBtn.disabled = false;
      showBanner('danger', (d) => d.errCancelled('empty WebAuthn response'));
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

    const pins = {
      rpId: env.rpId,
      origin: env.origin,
      credentialId: credInfo.credentialId,
      publicKey: credInfo.publicKeyHex,
    };

    const check = await S.verifyPasskeyAssertionDetailed(assertionObj, testPayloadBytes, pins);
    if (!check.ok) {
      pendingCred = null;
      els.retryTestBtn.classList.add('hidden');
      els.enrollBtn.disabled = false;
      showBanner('danger', (d) => d.errTestFailed(check.code, check.reason));
      return;
    }

    pendingCred = null;
    els.retryTestBtn.classList.add('hidden');
    // Hide the create button after success so a second tap cannot accidentally create a second passkey
    els.enrollBtn.classList.add('hidden');
    els.enrollBtn.disabled = true;
    els.startAgainConfirm.classList.add('hidden');

    const block = {
      v: 1,
      rpId: env.rpId,
      origin: env.origin,
      credentialId: credInfo.credentialId,
      publicKey: credInfo.publicKeyHex,
      testNonce,
      testAssertion: assertionObj,
    };
    completedBlockText = JSON.stringify(block, null, 2) + '\n';
    completedFingerprint = await S.computeEnrolmentFingerprint(env.rpId, credInfo.credentialId, credInfo.publicKeyHex);
    hasUncopiedBlock = true;

    els.fpValue.textContent = S.formatFingerprintRows(completedFingerprint, 3);
    els.enrolmentJson.textContent = completedBlockText;
    els.resultCard.classList.remove('hidden');
    showBanner('ok', (d) => d.okDone);
  }

  async function startEnrolment() {
    if (!env || !env.ok) return;
    els.resultCard.classList.add('hidden');
    els.retryTestBtn.classList.add('hidden');
    completedBlockText = '';
    completedFingerprint = '';
    els.enrollBtn.disabled = true;
    showBanner('warn', (d) => d.stepCreating);

    const createChallenge = new Uint8Array(32);
    const userId = new Uint8Array(32);
    crypto.getRandomValues(createChallenge);
    crypto.getRandomValues(userId);

    let cred;
    try {
      cred = await navigator.credentials.create({
        publicKey: {
          challenge: createChallenge,
          rp: { id: env.rpId, name: 'M-Lib release signing' },
          user: {
            id: userId,
            name: 'M-Lib release signing',
            displayName: 'M-Lib release signing',
          },
          pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
          authenticatorSelection: {
            residentKey: 'required',
            requireResidentKey: true,
            userVerification: 'required',
          },
          attestation: 'none',
          timeout: 120000,
        },
      });
    } catch (err) {
      els.enrollBtn.disabled = false;
      const msg = err && err.message ? err.message : String(err);
      showBanner('danger', (d) => d.errCancelled(msg));
      return;
    }

    if (!cred || !cred.response) {
      els.enrollBtn.disabled = false;
      showBanner('danger', (d) => d.errCancelled('empty WebAuthn credential'));
      return;
    }

    const resp = cred.response;
    const alg = typeof resp.getPublicKeyAlgorithm === 'function' ? resp.getPublicKeyAlgorithm() : null;
    if (alg !== -7) {
      els.enrollBtn.disabled = false;
      showBanner('danger', (d) => d.errAlg(String(alg)));
      return;
    }
    const spkiBuf = typeof resp.getPublicKey === 'function' ? resp.getPublicKey() : null;
    if (!spkiBuf) {
      els.enrollBtn.disabled = false;
      showBanner('danger', (d) => d.errSpkiMissing);
      return;
    }
    const spkiBytes = new Uint8Array(spkiBuf);
    const publicKeyHex = S.bytesToHex(spkiBytes);
    if (spkiBytes.length !== 91 || !S.validateP256SpkiHex(publicKeyHex)) {
      els.enrollBtn.disabled = false;
      showBanner('danger', (d) => d.errSpkiInvalid(spkiBytes.length));
      return;
    }

    const rawId = new Uint8Array(cred.rawId);
    const credentialId = S.encodeBase64Url(rawId);
    await runTestSignature({ rawId, credentialId, publicKeyHex });
  }

  els.langBtn.addEventListener('click', () => {
    lang = lang === 'en' ? 'da' : 'en';
    renderText();
  });

  els.themeBtn.addEventListener('click', () => {
    theme = S.applyTheme(theme === 'dark' ? 'light' : 'dark');
    renderText();
  });

  els.enrollBtn.addEventListener('click', () => {
    startEnrolment();
  });

  els.retryTestBtn.addEventListener('click', () => {
    if (pendingCred) runTestSignature(pendingCred);
  });

  els.copyBtn.addEventListener('click', async () => {
    if (!completedBlockText) return;
    try {
      const ok = await S.copyText(completedBlockText);
      if (ok) hasUncopiedBlock = false;
      showBanner(ok ? 'ok' : 'warn', (d) => (ok ? d.copied : d.copyFailed));
    } catch {
      showBanner('warn', (d) => d.copyFailed);
    }
  });

  els.startAgainLink.addEventListener('click', () => {
    els.startAgainConfirm.classList.remove('hidden');
  });

  els.startAgainNo.addEventListener('click', () => {
    els.startAgainConfirm.classList.add('hidden');
  });

  els.startAgainYes.addEventListener('click', () => {
    hasUncopiedBlock = false;
    completedBlockText = '';
    completedFingerprint = '';
    pendingCred = null;
    els.startAgainConfirm.classList.add('hidden');
    els.resultCard.classList.add('hidden');
    els.statusBanner.classList.add('hidden');
    lastBanner = null;
    els.enrollBtn.classList.remove('hidden');
    els.enrollBtn.disabled = false;
  });

  window.addEventListener('beforeunload', (ev) => {
    if (hasUncopiedBlock) {
      ev.preventDefault();
      ev.returnValue = '';
    }
  });

  // Boot environment check
  env = S.checkPageEnvironment();
  renderText();
  if (!env.ok) {
    els.enrollBtn.disabled = true;
    if (env.code === 'framed') {
      showBanner('danger', (d) => d.errFramed);
    } else if (env.code === 'service_worker') {
      showBanner('danger', (d) => d.errServiceWorker);
    } else {
      showBanner('danger', (d) => d.errWrongOrigin(env.origin));
    }
    return;
  }
  if (!navigator.credentials || typeof navigator.credentials.create !== 'function') {
    els.enrollBtn.disabled = true;
    showBanner('danger', (d) => d.errNoWebAuthn);
  }
})();
