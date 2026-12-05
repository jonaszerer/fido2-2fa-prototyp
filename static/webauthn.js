// Browser-Seite (Client) des Prototyps.
// Nutzt die nativen JSON-Hilfen der WebAuthn-API (Chrome/Edge 129+, Firefox 119+).

const log = (msg) => { document.getElementById("log").textContent = msg; };
document.getElementById("origin").textContent = location.origin;

async function post(url, body) {
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: body ? JSON.stringify(body) : null,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.message || `${url}: HTTP ${res.status}`);
  return data;
}

// Browser-Fehler der WebAuthn-API verstaendlich machen
function explain(e) {
  if (e.name === "InvalidStateError") return "Dieser Token ist an diesem Konto bereits registriert.";
  if (e.name === "NotAllowedError") return "Token-Dialog abgebrochen oder Zeit abgelaufen.";
  if (e.name === "SecurityError")
    return `Browser verweigert WebAuthn fuer ${location.origin} (${e.message}).\n` +
           "Seite ueber localhost aufrufen; bei HTTPS muss das Zertifikat vertrauenswuerdig sein.";
  return e.message || String(e);
}

async function registerToken() {
  log("Token einstecken, PIN eingeben und Token berühren ...");
  const options = await post("/api/register/begin");
  const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(options.publicKey);
  const credential = await navigator.credentials.create({ publicKey });
  const t0 = performance.now();
  const result = await post("/api/register/complete", credential.toJSON());
  log("Token registriert:\n" + JSON.stringify(result, null, 2) +
      `\nServerprüfung: ${(performance.now() - t0).toFixed(0)} ms`);
}

// Merkt sich, welches Konto in dieser Sitzung schon angelegt wurde. Scheitert
// danach nur der Token-Schritt, wird beim naechsten Absenden nicht erneut
// ein Konto angelegt, sondern nur die Token-Registrierung wiederholt.
let createdUsername = null;

document.getElementById("form-register").onsubmit = async (ev) => {
  ev.preventDefault();
  const form = ev.target;
  const username = form.username.value.trim().toLowerCase();
  try {
    if (createdUsername !== username) {
      log("Konto wird angelegt ...");
      await post("/api/account/create", { username, password: form.password.value });
      createdUsername = username;
    }
    form.password.value = "";  // Passwort nicht im Formular stehen lassen
    await registerToken();
  } catch (e) {
    log("Fehler bei der Registrierung:\n" + explain(e));
  }
};

document.getElementById("btn-add-token").onclick = async () => {
  try {
    await registerToken();
  } catch (e) {
    log("Fehler bei der Registrierung:\n" + explain(e));
  }
};

// --- Neuer Token nach Verlust: Passwort + Freigabecode der Administration --
// Das Formular ist zunaechst ausgeblendet und wird ueber den Link unter
// "Anmelden" (oder direkt ueber /#token-verloren) geoeffnet.
const reenrollBox = document.getElementById("token-verloren");

function showReenroll(show) {
  reenrollBox.hidden = !show;
  if (show) {
    reenrollBox.scrollIntoView({ behavior: "smooth", block: "start" });
    document.getElementById("re-username").focus();
  } else if (location.hash === "#token-verloren") {
    history.replaceState(null, "", location.pathname);
  }
}

document.getElementById("link-token-verloren").onclick = (ev) => {
  ev.preventDefault();
  history.replaceState(null, "", "#token-verloren");
  showReenroll(true);
};
document.getElementById("btn-reenroll-abbrechen").onclick = () => showReenroll(false);
if (location.hash === "#token-verloren") showReenroll(true);

document.getElementById("form-reenroll").onsubmit = async (ev) => {
  ev.preventDefault();
  const form = ev.target;
  try {
    log("Freigabecode wird geprüft ...");
    await post("/api/reenroll", {
      username: form.username.value,
      password: form.password.value,
      code: form.code.value,
    });
    form.password.value = "";
    form.code.value = "";  // Code ist jetzt verbraucht
    await registerToken();
  } catch (e) {
    log("Fehler bei der Neu-Registrierung:\n" + explain(e));
  }
};

// --- Anmeldung: Stufe 1 Passwort, Stufe 2 Token ---------------------------
const retryBtn = document.getElementById("btn-retry-token");

async function loginToken() {
  log("Passwort ok. PIN eingeben und Token berühren ...");
  const options = await post("/api/login/begin");
  const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(options.publicKey);
  const assertion = await navigator.credentials.get({ publicKey });
  const t0 = performance.now();
  const result = await post("/api/login/complete", assertion.toJSON());
  log(`Angemeldet. Serverprüfung: ${(performance.now() - t0).toFixed(0)} ms`);
  location.href = result.redirect;
}

async function runLoginToken() {
  try {
    retryBtn.hidden = true;
    await loginToken();
  } catch (e) {
    // Fehlerfall 3: Abbruch/Timeout -> nicht angemeldet, Stufe 2 neu startbar
    log("Fehler bei der Anmeldung:\n" + explain(e));
    retryBtn.hidden = false;
  }
}

document.getElementById("form-login").onsubmit = async (ev) => {
  ev.preventDefault();
  const form = ev.target;
  try {
    retryBtn.hidden = true;
    log("Passwort wird geprüft ...");
    await post("/api/login/password", {
      username: form.username.value,
      password: form.password.value,
    });
    form.password.value = "";
  } catch (e) {
    log("Fehler bei der Anmeldung:\n" + explain(e));
    return;
  }
  await runLoginToken();
};

retryBtn.onclick = runLoginToken;
