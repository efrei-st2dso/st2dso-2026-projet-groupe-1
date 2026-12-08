"use strict";

const byId = (id) => document.getElementById(id);
const status = (message) => { byId("status").textContent = message; };
const formatDate = (epoch) => new Date(epoch * 1000).toLocaleString("fr-FR");
const label = (decision) => ({ retenu: "Retenu", non_retenu: "Non retenu" })[decision];

async function request(path, options) {
  const response = await fetch(path, options);
  if (!response.ok) {
    const body = await response.json().catch(() => ({}));
    throw new Error(typeof body.detail === "string" ? body.detail : "Action indisponible");
  }
  return response.status === 201 && !response.headers.get("content-type") ?
    null : response.json();
}

function addButton(parent, text, action) {
  const button = document.createElement("button");
  button.type = "button";
  button.textContent = text;
  button.addEventListener("click", async () => {
    button.disabled = true;
    try {
      await action();
    } catch (error) {
      status(error.message);
    } finally {
      button.disabled = false;
    }
  });
  parent.append(button);
}

async function showCase(id) {
  const dossier = await request("/api/cases/" + id);
  const el = byId("details");
  const heading = document.createElement("h3");
  heading.textContent = "Dossier " + id.slice(0, 8);
  const decision = document.createElement("p");
  decision.textContent = dossier.decision ?
    label(dossier.decision) + " · Suppression prévue le " + formatDate(dossier.purge_at) :
    "En attente de décision";
  el.replaceChildren(heading, decision);
  if (dossier.purged_at) {
    const note = document.createElement("p");
    note.textContent = "Pièces supprimées le " + formatDate(dossier.purged_at);
    el.append(note);
  }
  const list = document.createElement("ul");
  for (const [index, documentInfo] of dossier.documents.entries()) {
    const item = document.createElement("li");
    const link = document.createElement("a");
    link.href = "/api/cases/" + id + "/documents/" + documentInfo.id;
    link.textContent = "Télécharger la pièce " + (index + 1);
    item.append(link);
    list.append(item);
  }
  if (list.childElementCount) el.append(list);
  if (!dossier.decision) {
    for (const value of ["retenu", "non_retenu"]) {
      addButton(el, label(value), async () => {
        await request("/api/cases/" + id + "/decision", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ decision: value })
        });
        await showCase(id);
      });
    }
  }
  el.hidden = false;
}

async function listCases(cases) {
  byId("cases").replaceChildren();
  for (const entry of cases) {
    addButton(byId("cases"), entry.case_id.slice(0, 8) + " · " +
      formatDate(entry.created_at), () => showCase(entry.case_id));
  }
  if (cases.length === 0) byId("cases").textContent = "Aucun dossier.";
}

if (location.pathname === "/depot") {
  const form = byId("deposit");
  const token = location.hash.slice(1);
  history.replaceState(null, "", "/depot");
  byId("title").textContent = "Déposer mes pièces";
  byId("intro").textContent = "Utilisez uniquement des documents fictifs.";
  form.hidden = false;
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const button = form.querySelector("button");
    button.disabled = true;
    let sent = 0;
    try {
      for (const file of byId("files").files) {
        await request("/api/deposits", {
          method: "POST",
          headers: { "Content-Type": "application/pdf", "X-Deposit-Token": token },
          body: file
        });
        sent++;
      }
      form.reset();
      status(sent + " pièce(s) déposée(s).");
    } catch (error) {
      status(sent + " pièce(s) déposée(s). " + error.message);
    } finally {
      button.disabled = false;
    }
  });
} else {
  if (location.search.includes("login=refusee")) status("Connexion refusée.");
  byId("login").hidden = false;
  request("/api/cases").then((cases) => {
    byId("login").hidden = true;
    byId("logout").hidden = false;
    byId("intro").textContent = "Gérez vos dossiers et communiquez un lien de dépôt aux candidats.";
    byId("agent").hidden = false;
    return listCases(cases);
  }).catch((error) => {
    if (error.message !== "Connexion requise") status(error.message);
  });
  byId("create").addEventListener("click", async () => {
    const button = byId("create");
    button.disabled = true;
    try {
      const entry = await request("/api/cases", { method: "POST" });
      byId("link").value = new URL(entry.deposit_path, location.origin).href;
      byId("invite").hidden = false;
      await listCases(await request("/api/cases"));
      await showCase(entry.case_id);
    } catch (error) {
      status(error.message);
    } finally {
      button.disabled = false;
    }
  });
  byId("copy").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(byId("link").value);
      status("Lien copié.");
    } catch {
      byId("link").select();
      status("Copiez le lien sélectionné.");
    }
  });
  byId("logout").addEventListener("click", async () => {
    try {
      const { redirect } = await request("/auth/logout", { method: "POST" });
      location.assign(redirect);
    } catch (error) {
      status(error.message);
    }
  });
}
