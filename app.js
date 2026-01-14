const $ = (sel) => document.querySelector(sel);

const output = $("#output");
const statusEl = $("#status");

const btnRegister = $("#btnRegister");
const btnLogin = $("#btnLogin");
const btnClear = $("#btnClear");

const displayNameEl = $("#displayName");
const usernameEl = $("#username");

const chkResidentKey = $("#chkResidentKey");
const chkUserVerification = $("#chkUserVerification");

const STORAGE_KEY = "webauthn_sandbox_v1";

function setStatus(text, kind = "info") {
  statusEl.textContent = text;
  if (kind === "ok") statusEl.style.color = "var(--ok)";
  else if (kind === "warn") statusEl.style.color = "var(--warn)";
  else if (kind === "bad") statusEl.style.color = "var(--bad)";
  else statusEl.style.color = "var(--muted)";
}

function log(obj) {
  output.textContent = typeof obj === "string" ? obj : JSON.stringify(obj, null, 2);
}

function bufferToBase64url(buf) {
  const bytes = new Uint8Array(buf);
  let str = "";
  for (const b of bytes) str += String.fromCharCode(b);
  const b64 = btoa(str);
  return b64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function base64urlToBuffer(b64url) {
  const b64 = b64url.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((b64url.length + 3) % 4);
  const str = atob(b64);
  const bytes = new Uint8Array(str.length);
  for (let i = 0; i < str.length; i++) bytes[i] = str.charCodeAt(i);
  return bytes.buffer;
}

function randomBuffer(len) {
  const bytes = new Uint8Array(len);
  crypto.getRandomValues(bytes);
  return bytes.buffer;
}

function loadSaved() {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}

function save(data) {
  localStorage.setItem(STORAGE_KEY, JSON.stringify(data));
}

function clearSaved() {
  localStorage.removeItem(STORAGE_KEY);
}

function canWebAuthn() {
  return window.isSecureContext && !!navigator.credentials && typeof PublicKeyCredential !== "undefined";
}

function publicKeyCredentialToJSON(cred) {
  if (!cred) return null;

  const out = {
    id: cred.id,
    type: cred.type,
    rawId: bufferToBase64url(cred.rawId),
    clientExtensionResults: cred.getClientExtensionResults?.() || {},
    response: {},
  };

  const resp = cred.response;

  // Attestation
  if (resp && resp.attestationObject) {
    out.response = {
      clientDataJSON: bufferToBase64url(resp.clientDataJSON),
      attestationObject: bufferToBase64url(resp.attestationObject),
      transports: resp.getTransports ? resp.getTransports() : undefined,
      publicKeyAlgorithm: resp.getPublicKeyAlgorithm ? resp.getPublicKeyAlgorithm() : undefined,
    };
  }

  // Assertion
  if (resp && resp.authenticatorData) {
    out.response = {
      clientDataJSON: bufferToBase64url(resp.clientDataJSON),
      authenticatorData: bufferToBase64url(resp.authenticatorData),
      signature: bufferToBase64url(resp.signature),
      userHandle: resp.userHandle ? bufferToBase64url(resp.userHandle) : null,
    };
  }

  return out;
}

async function register() {
  if (!canWebAuthn()) {
    setStatus("WebAuthn not available. Must be HTTPS and top-level.", "bad");
    log("WebAuthn requires HTTPS and usually must not be blocked by Permissions Policy.");
    return;
  }

  const displayName = displayNameEl.value.trim() || "GitHub Pages User";
  const username = usernameEl.value.trim() || "gh.user";

  setStatus("Creating credential...", "warn");

  const challenge = randomBuffer(32);
  const userId = randomBuffer(16);

  const residentKey = chkResidentKey.checked;
  const uv = chkUserVerification.checked ? "required" : "preferred";

  const publicKey = {
    challenge,
    rp: {
      name: "GitHub Pages WebAuthn Sandbox",
      id: window.location.hostname, // youruser.github.io
    },
    user: {
      id: new Uint8Array(userId),
      name: username,
      displayName,
    },
    pubKeyCredParams: [
      { type: "public-key", alg: -7 },
      { type: "public-key", alg: -257 },
    ],
    authenticatorSelection: {
      residentKey: residentKey ? "required" : "preferred",
      userVerification: uv,
    },
    timeout: 60000,
    attestation: "none",
  };

  try {
    const cred = await navigator.credentials.create({ publicKey });
    const json = publicKeyCredentialToJSON(cred);
    log(json);

    save({
      createdAt: new Date().toISOString(),
      credentialId: json.rawId,
      username,
      displayName,
      rpId: window.location.hostname,
    });

    setStatus("Credential created and saved locally.", "ok");
    updateButtons();
  } catch (err) {
    console.error(err);
    setStatus("Register failed: " + err.name, "bad");
    log({ error: err.name, message: err.message });
  }
}

async function login() {
  if (!canWebAuthn()) {
    setStatus("WebAuthn not available. Must be HTTPS.", "bad");
    return;
  }

  const saved = loadSaved();
  if (!saved) {
    setStatus("No saved credential. Register first.", "warn");
    log("No saved credential. Click Register first.");
    return;
  }

  setStatus("Requesting assertion...", "warn");

  const challenge = randomBuffer(32);
  const uv = chkUserVerification.checked ? "required" : "preferred";

  const publicKey = {
    challenge,
    rpId: saved.rpId || window.location.hostname,
    timeout: 60000,
    userVerification: uv,
  };

  if (!chkResidentKey.checked) {
    publicKey.allowCredentials = [
      { type: "public-key", id: base64urlToBuffer(saved.credentialId) },
    ];
  }

  try {
    const assertion = await navigator.credentials.get({ publicKey });
    const json = publicKeyCredentialToJSON(assertion);
    log(json);
    setStatus("Assertion received (not verified).", "ok");
  } catch (err) {
    console.error(err);
    setStatus("Login failed: " + err.name, "bad");
    log({ error: err.name, message: err.message });
  }
}

function updateButtons() {
  const saved = loadSaved();
  btnLogin.disabled = !saved;
  btnClear.disabled = !saved;

  if (saved) setStatus("Saved credential for " + saved.username, "ok");
  else setStatus("No saved credential. Register to begin.", "info");
}

btnRegister.addEventListener("click", register);
btnLogin.addEventListener("click", login);
btnClear.addEventListener("click", () => {
  clearSaved();
  log("Cleared saved credential from localStorage.");
  setStatus("Cleared saved credential.", "warn");
  updateButtons();
});

window.addEventListener("load", () => {
  if (!window.isSecureContext) {
    setStatus("Not a secure context. Must be HTTPS.", "bad");
    log("This page must be served over HTTPS for WebAuthn to work.");
    return;
  }
  if (!canWebAuthn()) {
    setStatus("WebAuthn not supported here. Try Chrome/Edge/Safari.", "bad");
    return;
  }
  updateButtons();
});
