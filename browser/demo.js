import { JULYSESClient } from "./julyses-client.js";
const $ = s => document.querySelector(s);
const client = new JULYSESClient();
let envelope = null;
const CONTEXT = "org.julyses.demo/text/v1";
function status(message, error = false) { const el = $("#status"); el.textContent = message; el.dataset.state = error ? "error" : "ok"; }
function download(bytes, name) { const url = URL.createObjectURL(new Blob([bytes], { type: "application/octet-stream" })); const a = document.createElement("a"); a.href = url; a.download = name; a.click(); setTimeout(() => URL.revokeObjectURL(url), 1000); }

$("#encrypt").addEventListener("click", async () => {
  const passField = $("#password");
  const password = new TextEncoder().encode(passField.value);
  const data = new TextEncoder().encode($("#plaintext").value);
  if (!password.length || !data.length) { password.fill(0); data.fill(0); return status("Unesi lozinku i testni sadržaj.", true); }
  try { envelope = await client.encrypt(data, password, CONTEXT); download(envelope, "julyses-demo.jyses"); $("#plaintext").value = ""; status("JULYSES envelope v1 izrađen i preuzet."); }
  catch (e) { status(e.message, true); }
  finally { passField.value = ""; }
});

$("#file").addEventListener("change", async e => {
  const file = e.target.files?.[0]; if (!file) return;
  if (file.size > 256 * 1024 * 1024 + 60) return status("Datoteka prelazi ograničenje prototipa.", true);
  envelope = new Uint8Array(await file.arrayBuffer()); status(`Učitana je datoteka: ${file.name}`);
});

$("#decrypt").addEventListener("click", async () => {
  const passField = $("#password"); const password = new TextEncoder().encode(passField.value);
  if (!envelope || !password.length) { password.fill(0); return status("Odaberi JULYSES datoteku i unesi lozinku.", true); }
  try { const plain = await client.decrypt(envelope, password, CONTEXT); $("#result").value = new TextDecoder().decode(plain); plain.fill(0); status("Autentifikacija i dekripcija uspješne."); }
  catch (e) { status(e.message, true); }
  finally { passField.value = ""; }
});

$("#lock").addEventListener("click", async () => {
  try { await client.lock(); $("#result").value = ""; $("#plaintext").value = ""; $("#password").value = ""; status("Engine zaključan; sučelje očišćeno."); }
  catch (e) { status(e.message, true); }
});
window.addEventListener("pagehide", () => client.terminate());
status("Inicijalizacija JULYSES WASM enginea…");
