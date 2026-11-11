// Browser-Seite (Client) des Rauchtests.
// Nutzt die nativen JSON-Hilfen der WebAuthn-API (Chrome/Edge 129+, Firefox 119+).

const log = (msg) => { document.getElementById("log").textContent = msg; };
document.getElementById("origin").textContent = location.origin;

async function post(url, body) {
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: body ? JSON.stringify(body) : null,
  });
  if (!res.ok) throw new Error(`${url}: HTTP ${res.status} ${await res.text()}`);
  return res.json();
}

document.getElementById("btn-register").onclick = async () => {
  try {
    log("Token einstecken, PIN eingeben und Token beruehren ...");
    const options = await post("/api/register/begin");
    const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(options.publicKey);
    const credential = await navigator.credentials.create({ publicKey });
    const result = await post("/api/register/complete", credential.toJSON());
    log("Registrierung erfolgreich:\n" + JSON.stringify(result, null, 2));
  } catch (e) {
    log("Fehler bei der Registrierung:\n" + e);
  }
};

document.getElementById("btn-login").onclick = async () => {
  try {
    log("PIN eingeben und Token beruehren ...");
    const options = await post("/api/authenticate/begin");
    const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(options.publicKey);
    const assertion = await navigator.credentials.get({ publicKey });
    const t0 = performance.now();
    const result = await post("/api/authenticate/complete", assertion.toJSON());
    log("Anmeldung erfolgreich:\n" + JSON.stringify(result, null, 2) +
        `\nServerpruefung: ${(performance.now() - t0).toFixed(0)} ms`);
  } catch (e) {
    log("Fehler bei der Anmeldung:\n" + e);
  }
};
