// Tout ce qui vient des utilisateurs passe par textContent : aucun HTML n'est jamais composé.
const $ = s => document.querySelector(s);
const h = (nom, props = {}, ...enfants) => {
  const e = document.createElement(nom);
  for (const [k, v] of Object.entries(props)) {
    if (v == null || v === false) continue;
    if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (k === "class") e.className = v;
    else if (k === "value") e.value = v;
    else e.setAttribute(k, v === true ? "" : v);
  }
  e.append(...enfants.flat(9).filter(x => x != null && x !== false));
  return e;
};
const MODES = ["Bus urbain", "Métro", "Tramway", "Train", "Bus interurbain"];
const FOIS = [["validation observée", "Vu sur une carte"], ["relevé", "Relevé sur place"], ["déduit", "Déduit"]];
const plat = t => t.normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLowerCase();
const jour = d => new Date(d).toLocaleDateString("fr-FR", { day: "numeric", month: "short", year: new Date(d).getFullYear() === new Date().getFullYear() ? undefined : "numeric" });
const s = (n, mot) => `${n.toLocaleString("fr-FR")} ${mot}${n > 1 ? "s" : ""}`;

// ── Serveur

class Echec extends Error { constructor(statut, message) { super(message); this.statut = statut; } }
async function api(route, corps) {
  let r;
  try {
    r = await fetch("/admin/api/" + route, corps === undefined ? {} : { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(corps) });
  } catch { throw new Echec(0, "Pas de connexion. Réessaie."); }
  const d = await r.json().catch(() => ({}));
  if (r.status === 401 && ouvert) { ouvert = false; $("#feuille").close(); entrer(); throw new Echec(401, "Session fermée."); }
  if (!r.ok) throw new Echec(r.status, d.message || (r.status === 429 ? "Trop de demandes. Attends une minute." : "Le serveur n'a pas répondu comme prévu."));
  return d;
}
let minuterie;
function dire(texte) {
  const m = $("#mot"); m.textContent = texte; m.classList.add("la");
  clearTimeout(minuterie); minuterie = setTimeout(() => m.classList.remove("la"), 3200);
}
/** Lance une action depuis un bouton : il attend, et l'erreur se lit. */
const agir = f => async ev => {
  const b = ev?.currentTarget; if (b) b.disabled = true;
  try { await f(ev); } catch (e) { if (e.statut !== 401) dire(e.message); } finally { if (b) b.disabled = false; }
};
/** Un bouton qui demande confirmation à sa place. */
const confirmer = (props, texte, question, f) => {
  let pret, b = h("button", { type: "button", ...props, onclick: ev => {
    if (pret) { clearTimeout(pret); pret = null; b.textContent = texte; return agir(f)(ev); }
    b.textContent = question; pret = setTimeout(() => { pret = null; b.textContent = texte; }, 4000);
  } }, texte);
  return b;
};

// ── Passkey

const octets = t => Uint8Array.from(atob(t.replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0));
const texte64 = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const refus = e => e.name === "NotAllowedError" ? "Passkey annulée." : e.name === "InvalidStateError" ? "Cet appareil a déjà une passkey ici." : e.message;

async function creerPasskey(o, plus) {
  let c;
  try {
    c = await navigator.credentials.create({ publicKey: { ...o, challenge: octets(o.challenge), user: { ...o.user, id: octets(o.user.id) },
      excludeCredentials: o.excludeCredentials.map(x => ({ ...x, id: octets(x.id) })) } });
  } catch (e) { throw new Echec(0, refus(e)); }
  await api("inscrire", { ...plus, reponse: { clientDataJSON: texte64(c.response.clientDataJSON), attestationObject: texte64(c.response.attestationObject) } });
}
async function presenterPasskey(porte) {
  let c;
  try { c = await navigator.credentials.get({ publicKey: { challenge: octets(porte.defi), rpId: porte.domaine, userVerification: "required", timeout: 120000 } }); }
  catch (e) { throw new Echec(0, refus(e)); }
  const r = c.response;
  await api("connecter", { id: texte64(c.rawId), reponse: { clientDataJSON: texte64(r.clientDataJSON), authenticatorData: texte64(r.authenticatorData), signature: texte64(r.signature) } });
}

let ouvert = false, qui = "";
const porte = (...corps) => h("div", { class: "porte" }, h("div", {}, h("h1", {}, "NaviReader"), corps));
async function entrer(tout = true) {
  const app = $("#app");
  let p;
  try { p = await api("porte"); }
  catch (e) { return app.replaceChildren(porte(h("p", {}, e.message), h("button", { class: "bouton", onclick: () => entrer() }, "Réessayer"))); }
  if (p.etat === "ouverte") { ouvert = true; qui = p.qui; return demarrer(); }
  const erreur = h("p", { class: "erreur", role: "alert" });
  const parPasskey = async (auto) => {
    erreur.textContent = "";
    try { await presenterPasskey(p); await entrer(); }
    catch (e) {
      if (!auto) erreur.textContent = e.message;
      const neuf = await api("porte").catch(() => null); if (neuf?.defi) p = neuf;     // un défi ne sert qu'une fois
    }
  };
  if (p.etat === "fermee") return app.replaceChildren(porte(h("p", {}, "Aucune passkey n'est enregistrée. Il faut d'abord tirer une clé d'accès sur le serveur.")));
  if (p.etat === "cle") {
    const cle = h("input", { "aria-label": "Clé d'accès", placeholder: "XXXXX-XXXXX-XXXXX-XXXXX", autocomplete: "off", autocapitalize: "characters", spellcheck: "false", required: true });
    app.replaceChildren(porte(h("p", {}, "Saisis ta clé d'accès. Elle ne sert qu'une fois, ta passkey la remplace ensuite."),
      h("form", { onsubmit: async ev => {
        ev.preventDefault(); erreur.textContent = ""; const b = ev.submitter; if (b) b.disabled = true;
        try { await creerPasskey(await api("cle", { cle: cle.value }), { cle: cle.value }); await entrer(); }
        catch (e) { erreur.textContent = e.message; } finally { if (b) b.disabled = false; }
      } }, cle, h("button", { class: "bouton" }, "Créer ma passkey")),
      p.passkey && h("button", { class: "lien", onclick: () => parPasskey() }, "J'ai déjà une passkey"), erreur));
    return;
  }
  app.replaceChildren(porte(h("p", {}, "Modération et réglages des lignes et des arrêts."),
    h("button", { class: "bouton", onclick: () => parPasskey() }, "Continuer avec ma passkey"), erreur));
  if (tout) parPasskey(true);      // Safari l'accepte sans geste une fois par page
}

// ── Données partagées

let lignes = new Map(), exploitants = {}, conflits = null;
const vue = { onglet: "avancement", par: "lignes", mode: "Métro", etat: "tous", cherche: "" };
/** Le logo officiel d'une ligne, celui du plan Transiplan. Les bus et les TER n'en ont pas : un bloc à leur couleur. */
const logoDe = ({ nom, mode }) => {
  const n = nom.toLowerCase();
  if (mode === "Métro") return /^(\d+|3b|7b)$/.test(n) ? "metro-" + n.replace("b", "bis") : null;
  if (mode === "RER" || mode === "Transilien") return (mode === "RER" ? "rer-" : "train-") + n;
  if (mode === "Tramway") return "tram-" + n.slice(1);
  if (mode === "Câble") return "cable-1";
  if (mode === "Funiculaire") return "funiculaire";
  if (n === "orlyval") return "orlyval";
  if (n === "tvm") return "tvm";
  return /^tzen ?[14]$/.test(n) ? "tzen-" + n.at(-1) : null;
};
const image = (fichier, props) => h("img", { src: `/admin/logos/${fichier}.svg`, ...props });
const bloc = l => {
  const e = h("span", { class: "indice", title: l?.nom }, l?.nom ?? "?");
  if (l?.fond) { e.style.background = "#" + l.fond; e.style.color = "#" + l.encre; }
  return e;
};
const indice = id => {
  const l = lignes.get(id), logo = l && logoDe(l);
  if (!logo) return bloc(l ?? { nom: id });
  const i = image(logo, { class: "logo", alt: l.nom, title: l.nom });
  i.addEventListener("error", () => i.replaceWith(bloc(l)));
  return i;
};
const famille = m => m === "Métro" || m === "Funiculaire" ? "Métro" : m === "Tramway" || m === "Câble" ? "Tram" : /Bus/.test(m) ? "Bus" : "Train";
const ordreLigne = (a, b) => (lignes.get(a)?.nom ?? a).localeCompare(lignes.get(b)?.nom ?? b, "fr", { numeric: true });

async function demarrer() {
  const d = await api("lignes");
  lignes = new Map(d.lignes.map(([id, nom, mode, fond, encre, courses]) => [id, { id, nom, mode, fond, encre, courses }]));
  exploitants = d.exploitants;
  montrer(vue.onglet);
  api("conflits").then(c => { conflits = c; barre(); }).catch(() => {});
}
const nbConflits = () => conflits ? conflits.votes.length + conflits.livres.length + conflits.signales.length : 0;
const ONGLETS = [["avancement", "Avancement"], ["conflits", "Conflits"], ["arrets", "Arrêts"], ["regles", "Règles"]];
function barre() {
  const n = h("header", { class: "barre" }, h("strong", {}, "NaviReader"),
    h("nav", { "aria-label": "Sections" }, ONGLETS.map(([id, nom]) => h("button", { "aria-current": vue.onglet === id && "page", onclick: () => { vue.cherche = ""; montrer(id); } }, nom,
      id === "conflits" && nbConflits() > 0 && h("small", {}, nbConflits())))),
    h("button", { class: "moi", onclick: agir(acces) }, qui));
  $(".barre")?.replaceWith(n);
  return n;
}
const cadre = (...corps) => h("main", {}, h("h1", { class: "cache" }, ONGLETS.find(o => o[0] === vue.onglet)[1]), corps);
let tour = 0;
async function montrer(onglet) {
  const app = $("#app"), moi = ++tour, meme = vue.onglet === onglet && $("main");
  vue.onglet = onglet;
  if (!meme) { app.replaceChildren(barre(), cadre()); scrollTo(0, 0); }
  try {
    const corps = await PAGES[onglet]();
    if (moi === tour) app.replaceChildren(barre(), cadre(corps));
  } catch (e) {
    if (moi === tour && e.statut !== 401) app.replaceChildren(barre(), cadre(h("div", { class: "bloc" }, h("p", {}, e.message), h("p", {}, h("button", { class: "bouton", onclick: () => montrer(onglet) }, "Réessayer")))));
  }
}
const choix = (options, actuel, f) => h("div", { class: "choix", role: "group" }, options.map(([v, t]) =>
  h("button", { type: "button", "aria-pressed": String(v === actuel), onclick: () => f(v) }, t)));
const vide = texte => h("p", { class: "note" }, texte);
const bandeau = (titre, plus, modes = []) => h("h2", {}, modes.map(m => image("mode-" + m, { alt: "" })), h("span", {}, titre), plus != null && h("small", {}, plus));
const nouvelle = () => h("button", { class: "bouton", onclick: () => regler() }, "Nouvelle règle");
/** Une recherche qui ne redessine que sa liste, pour garder le clavier ouvert. */
function cherchable(invite, dessiner, ...outils) {
  const zone = h("div", {}, dessiner(plat(vue.cherche)));
  return [h("div", { class: "outils" }, h("input", { type: "search", placeholder: invite, "aria-label": invite, value: vue.cherche,
    oninput: ev => { vue.cherche = ev.target.value; zone.replaceChildren(...[dessiner(plat(vue.cherche))].flat(9).filter(Boolean)); } }), outils), zone];
}
const MAX = 120;
const coupee = (l, f, classe) => [h("div", { class: classe }, l.slice(0, MAX).map(f)), l.length > MAX && h("p", { class: "note" }, `${MAX} sur ${l.length.toLocaleString("fr-FR")}. Cherche pour affiner.`)];

// ── Avancement

const connus = c => c[1] + c[2] + c[3];
const part = c => (c[0] ? Math.floor(connus(c) * 100 / c[0]) : 0) + " %";
const somme = l => l.reduce((t, x) => t.map((v, i) => v + x[i]), [0, 0, 0, 0]);
const reste = c => h("span", { class: "reste" }, c[0] === connus(c) ? "complet" : `${(c[0] - connus(c)).toLocaleString("fr-FR")} à trouver`);
const parRetard = (a, b) => connus(a.c) / a.c[0] - connus(b.c) / b.c[0];
const rangLigne = ({ id, c }) => h("button", { class: "rang", onclick: agir(() => detailLigne(id, c)) }, indice(id), reste(c), h("span", { class: "nombre" }, part(c)));
/** Les lignes en retard une par une, les complètes en indices, comme dans la légende du plan. */
const tableau = l => {
  const manque = l.filter(x => connus(x.c) < x.c[0]).sort((a, b) => parRetard(a, b) || ordreLigne(a.id, b.id)), finies = l.filter(x => connus(x.c) === x.c[0]);
  return [manque.length > 0 && h("div", { class: "deux" }, manque.map(rangLigne)),
    finies.length > 0 && h("div", { class: "completes" }, finies.map(x => h("button", { "aria-label": `Ligne ${lignes.get(x.id).nom}, complète`, onclick: agir(() => detailLigne(x.id, x.c)) }, indice(x.id))))];
};
const rangReseau = toutes => x => h("button", { class: "rang", onclick: () => detailReseau(x, toutes) }, h("span", { class: "dsp" }, x.dsp ? `DSP ${x.dsp}` : x.e),
  h("span", { class: "texte" }, x.nom), reste(x.c), h("span", { class: "nombre" }, part(x.c)));

async function avancement() {
  const d = await api("couverture");
  const toutes = d.lignes.filter(x => lignes.has(x[0]) && x[1]).map(([id, ...c]) => ({ id, c })).sort((a, b) => ordreLigne(a.id, b.id));
  const reseaux = d.exploitants.map(([e, nom, dsp, n, vu, table, deduit, l]) => ({ e, nom, dsp, c: [n, vu, table, deduit], l })).filter(x => x.c[0]);
  const lots = reseaux.filter(x => x.dsp).sort((a, b) => a.dsp - b.dsp), autres = reseaux.filter(x => !x.dsp);
  const section = (titre, l, corps, modes) => l.length > 0 && [bandeau(titre, part(somme(l.map(x => x.c))), modes), corps];
  const liste = l => h("div", { class: "deux" }, l.map(rangReseau(toutes)));
  return cherchable("Ligne, réseau, DSP ou exploitant", q => {
    if (q) {
      const n = q.replace(/^dsp ?/, ""), l = toutes.filter(x => plat(lignes.get(x.id).nom).startsWith(q)), r = reseaux.filter(x => plat(x.nom).includes(q) || String(x.dsp) === n || String(x.e) === q);
      if (!l.length && !r.length) return vide("Ni ligne ni réseau à ce nom.");
      return [r.length > 0 && [bandeau("Réseaux", r.length), liste(r)], l.length > 0 && [bandeau("Lignes", l.length), coupee(l, rangLigne, "deux")]];
    }
    const mode = m => toutes.filter(x => famille(lignes.get(x.id).mode) === m);
    return [["Métro", "Métro", ["metro"]], ["Train", "Train et RER", ["train", "rer"]], ["Tram", "Tram et câble", ["tram", "cable"]]].map(([m, titre, logos]) => section(titre, mode(m), tableau(mode(m)), logos))
      .concat([section("Réseaux de bus", lots, liste(lots), ["bus"]), section("Hors délégation", autres, liste(autres))]);
  });
}
function detailReseau(x, toutes) {
  feuille(x.nom, h("p", { class: "note" }, [x.dsp && `DSP ${x.dsp}`, `exploitant ${x.e}`, compte(x.c)].filter(Boolean).join(", ")), bandeau("Lignes", x.l.length), tableau(toutes.filter(y => x.l.includes(y.id))));
}
const compte = c => `${connus(c).toLocaleString("fr-FR")} arrêts connus sur ${c[0].toLocaleString("fr-FR")}`;
async function detailLigne(id, c) {
  const l = lignes.get(id), { arrets } = await api("ligne/" + encodeURIComponent(id));
  const course = l.courses.find(([e]) => exploitants[e]) ?? l.courses.at(-1);
  const manque = arrets.filter(a => !a.foi), su = arrets.filter(a => a.foi);
  const codes = a => [...new Set(a.codes.map(k => k[2]))];
  const rang = a => h("button", { class: "rang", onclick: () => regler({ genre: "arret", exploitant: course?.[0], course: course?.[1], mode: course?.[2] ?? "Train", nom: a.nom, lat: a.lat, lon: a.lon, ligne: id }) },
    h("span", { class: "texte" }, a.nom, !a.foi && a.anciens > 0 && h("span", { class: "second" }, "Connu chez l'ancien exploitant seulement"), a.foi && a.foi !== "table" && h("span", { class: "second" }, a.foi === "vu" ? "Vu sur une carte" : "Déduit")),
    h("span", { class: "marque" + (a.foi ? "" : " neuf") }, a.foi ? codes(a).slice(0, 3).join(", ") + (codes(a).length > 3 ? "…" : "") : "Ajouter"));
  feuille([indice(id), exploitants[course?.[0]]], h("p", { class: "note" }, `${part(c)}, ${compte(c)}`),
    manque.length > 0 && [bandeau("À trouver", manque.length), manque.map(rang)], su.length > 0 && [bandeau("Connus", "Code"), su.map(rang)]);
}

// ── Conflits

async function pageConflits() {
  conflits = await api("conflits");
  const { votes, livres, signales, courses, gares } = conflits;
  if (![votes, livres, signales, courses, gares].some(l => l.length)) return vide("Aucune contradiction.");
  const bloc = (titre, aide, l, f) => l.length > 0 && [bandeau(titre, l.length), h("p", { class: "note" }, aide), h("div", { class: "deux" }, l.slice(0, MAX).map(f)), l.length > MAX && h("p", { class: "note" }, `${MAX} premiers affichés.`)];
  const oppose = a => h("button", { class: "rang", onclick: () => detailArret(a) }, indiceArret(a), h("span", { class: "texte" },
    a.livre && h("span", { class: "voix" }, h("span", {}, a.livre), h("span", {}, "dans l'app")), a.candidats.map(c => h("span", { class: "voix" }, h("span", {}, c.nom), h("span", {}, s(c.voix, "envoi")))),
    h("span", { class: "second" }, ouArret(a))));
  return [
    bloc("Entre utilisateurs", "Le même arrêt a reçu plusieurs noms.", votes, oppose),
    bloc("Avec l'app", "Des envois contredisent le nom que l'app affiche.", livres, oppose),
    bloc("Signalés faux", "Un utilisateur a signalé ce nom.", signales, oppose),
    bloc("Lignes ambiguës", "La même course désigne plusieurs lignes. Une règle suffit à trancher.", courses, c =>
      h("button", { class: "rang", onclick: () => regler({ genre: "ligne", exploitant: c.exploitant, course: c.course, mode: c.mode, parmi: c.lignes }) },
        h("span", { class: "texte" }, h("span", { class: "indices" }, c.lignes.map(indice)), h("span", { class: "second" }, `${c.exploitant_nom} (${c.exploitant}), course ${c.course}`)))),
    bloc("Gares ambiguës", "La table officielle donne deux noms au même code. L'app garde le premier.", gares, g =>
      h("div", { class: "rang" }, h("span", { class: "texte" }, g.noms.map(n => h("span", { class: "voix" }, h("span", {}, n), h("span", {}))), h("span", { class: "second" }, `Exploitant ${g.exploitant}, code ${g.code}`)))),
  ];
}

// ── Arrêts envoyés

const ETATS = { conteste: ["Contesté", "vif"], a_confirmer: ["À confirmer", ""], confirme: ["Confirmé", "bon"], tranche: ["Tranché", "bon"] };
const ORIGINES = { gps: "GPS", ligne: "liste", manuelle: "tapé", communaute: "confirmation", inconnue: "origine inconnue" };
const indiceArret = a => h("span", { class: "case" }, a.ligne ? indice(a.ligne) : h("span", { class: "indice" }, a.course ?? a.mode.slice(0, 5)));
const ouArret = a => `${a.exploitant_nom ?? "Exploitant"} (${a.exploitant}), code ${a.code}`;
const rangArret = a => h("button", { class: "rang", onclick: () => detailArret(a) }, indiceArret(a),
  h("span", { class: "texte" }, a.nom ?? a.candidats.map(c => c.nom).join(" ou "), h("span", { class: "second" }, ouArret(a))),
  a.livre ? h("span", { class: "marque" }, "Déjà livré") : h("span", { class: "marque " + ETATS[a.etat][1] }, ETATS[a.etat][0]));

async function arrets() {
  const { arrets: tous } = await api("arrets");
  if (!tous.length) return [h("div", { class: "outils" }, nouvelle()), vide("Aucun arrêt envoyé pour l'instant.")];
  const l = tous.filter(a => vue.etat === "tous" || (vue.etat === "attente" ? ["a_confirmer", "conteste"].includes(a.etat) && !a.livre : ["confirme", "tranche"].includes(a.etat) || a.livre));
  return cherchable("Nom, ligne ou code", q => {
      const t = l.filter(a => !q || a.candidats.some(c => plat(c.nom).includes(q)) || String(a.code) === q || String(a.exploitant) === q || plat(lignes.get(a.ligne)?.nom ?? "") === q);
      return t.length ? [bandeau("Arrêts envoyés", t.length.toLocaleString("fr-FR")), coupee(t, rangArret, "deux")] : vide("Aucun arrêt avec ce filtre.");
    }, choix([["tous", "Tous"], ["attente", "En attente"], ["regles", "Réglés"]], vue.etat, v => { vue.etat = v; montrer("arrets"); }));
}
function detailArret(a) {
  const faire = (route, corps, mot) => async () => { await api(route, { cle: a.cle, ...corps }); fermer(); dire(mot); conflits = await api("conflits"); montrer(vue.onglet); };
  const autre = h("input", { placeholder: "Un autre nom", "aria-label": "Un autre nom" });
  const c0 = a.candidats[0];
  feuille([indiceArret(a).firstChild, a.nom ?? "À trancher"],
    h("p", { class: "note" }, [a.exploitant_nom ? `${a.exploitant_nom} (${a.exploitant})` : `Exploitant ${a.exploitant}`, a.mode, a.course != null && `course ${a.course}`, `code ${a.code}`, `semaine du ${jour(a.semaine)}`].filter(Boolean).join(", "),
      a.exploitant === 3 && /Bus/.test(a.mode) && ". Ancien réseau RATP : ces bus ont changé d'exploitant.", a.livre && `. L'app affiche déjà « ${a.livre} », quoi que disent ces envois.`),
    bandeau("Noms envoyés", a.candidats.length),
    a.candidats.map(c => h("div", { class: "rang" }, h("span", { class: "texte" }, c.nom, h("span", { class: "second" }, [s(c.voix, "envoi"), ...c.origines.map(o => ORIGINES[o]), c.signale && `signalé ${c.signale} fois`].filter(Boolean).join(", "))),
      a.etat === "tranche" && a.nom === c.nom ? h("span", { class: "marque bon" }, "Choisi") : h("button", { class: "lien", onclick: agir(faire("trancher", { nom: c.nom }, "Nom choisi")) }, "Choisir"),
      confirmer({ class: "lien danger" }, "Retirer", "Confirmer", faire("supprimer", { nom: c.nom }, "Envoi retiré")))),
    h("div", { class: "bloc" },
      h("form", { class: "saisie", onsubmit: ev => { ev.preventDefault(); agir(faire("trancher", { nom: autre.value }, "Nom choisi"))(); } }, autre, h("button", { class: "bouton second-choix" }, "Choisir")),
      h("p", { class: "second" }, "Un nom choisi vaut pour ceux qui partagent leurs arrêts. Une règle arrive chez tout le monde au prochain patch."),
      h("button", { class: "bouton", onclick: () => regler({ genre: "arret", exploitant: a.exploitant, course: a.course, mode: a.mode, code: a.code, nom: a.nom ?? c0.nom, lat: c0.lat, lon: c0.lon }) }, "En faire une règle"),
      a.etat === "tranche" && h("button", { class: "bouton second-choix", onclick: agir(faire("rouvrir", {}, "Rendu au vote")) }, "Rendre au vote")));
}

// ── Règles

const EFFETS = { nouvelle: ["À publier", "neuf"], modifiee: ["Modifiée", "neuf"], retiree: ["Sera retirée", "vif"], "en ligne": ["En ligne", "bon"] };
async function pageRegles(d) {
  d ??= await api("regles");
  const attente = d.regles.filter(r => r.etat !== "en ligne").length;
  const rang = r => h("button", { class: "rang", onclick: () => r.etat === "retiree" ? dire("Elle partira au prochain patch.") : regler(r, true) }, r.genre === "ligne" && h("span", { class: "case" }, indice(r.ligne)),
    h("span", { class: "texte" }, r.genre === "ligne" ? `Ligne ${lignes.get(r.ligne)?.nom ?? r.ligne}` : r.nom,
      h("span", { class: "second" }, r.genre === "exploitant" ? `Exploitant ${r.exploitant}` : [`${r.exploitant_nom ?? "Exploitant"} (${r.exploitant})`, r.mode, r.course != null && `course ${r.course}`, r.code != null && `code ${r.code}`].filter(Boolean).join(", "))),
    h("span", { class: "marque " + EFFETS[r.etat][1] }, EFFETS[r.etat][0]));
  const groupe = (g, titre) => { const l = d.regles.filter(r => r.genre === g); return l.length > 0 && [bandeau(titre, l.length), h("div", { class: "deux" }, l.map(rang))]; };
  const active = d.publications.find(p => !p.annulee);
  return [
    h("div", { class: "bloc ligne" }, h("p", { class: "texte" }, h("strong", {}, attente ? s(attente, "changement") + " à publier" : `Patch ${d.patch.numero} en ligne`),
      h("span", { class: "second" }, attente ? ` L'app ${attente > 1 ? "les" : "le"} recevra dans l'heure.` : ` depuis le ${jour(d.patch.date)}`)),
      attente > 0 && confirmer({ class: "bouton" }, "Publier", "Confirmer", async () => { await api("publier", {}); dire("Patch publié"); montrer("regles"); }),
      h("button", { class: "bouton" + (attente ? " second-choix" : ""), onclick: () => regler() }, "Nouvelle règle")),
    d.regles.length ? [groupe("ligne", "Lignes"), groupe("arret", "Arrêts"), groupe("exploitant", "Exploitants")] : [bandeau("Règles"), vide("Aucune règle. Une règle dit quelle ligne ou quel arrêt lire pour un code de carte.")],
    bandeau("Essayer un code"), essayeur(),
    active && [bandeau("Dernière publication", jour(active.date)), h("div", { class: "rang" }, h("span", { class: "texte" }, s(active.regles, "règle"), h("span", { class: "second" }, "Annuler revient à la publication d'avant. Les règles restent ici.")),
      confirmer({ class: "lien danger" }, "Annuler", "Confirmer", async () => { await api("annuler", {}); dire("Publication annulée"); montrer("regles"); }))],
  ];
}
const champ = (nom, e, plus) => h("label", { class: "champ" }, h("span", {}, nom), e, plus);
const nombre = (v, invite = "") => h("input", { type: "text", inputmode: "numeric", pattern: "[0-9]*", maxlength: 5, value: v ?? "", placeholder: invite, autocomplete: "off" });
const liste = (options, v) => h("select", { value: v }, options.map(([k, t]) => h("option", { value: k, selected: k === v }, t)));
const entier = e => e.value.trim() === "" ? null : /^\d+$/.test(e.value.trim()) ? +e.value : e.value;

function essayeur() {
  const e = nombre(), c = nombre(null, "facultatif"), k = nombre(null, "facultatif"), m = liste(MODES.map(x => [x, x]), "Bus urbain"), sortie = h("div", { "aria-live": "polite" });
  let t;
  const lire = () => { clearTimeout(t); t = setTimeout(async () => {
    if (!e.value) return sortie.replaceChildren();
    try {
      const d = await api("lire?" + new URLSearchParams({ exploitant: e.value, course: c.value, code: k.value, mode: m.value }));
      const voir = v => h("div", { class: "rang" }, v.lignes.map(indice), h("span", { class: "texte" }, h("span", {}, v.arret?.[0] ?? (k.value ? `Code ${k.value}, inconnu` : v.lignes.length ? "Ligne reconnue" : c.value ? "Ligne inconnue" : v.exploitant ?? "Exploitant inconnu")),
        h("span", { class: "second" }, [v.exploitant ?? "Exploitant inconnu", v.arret && (v.arret[1] === "officiel" ? "table officielle" : "correction")].filter(Boolean).join(", "))));
      const pareil = JSON.stringify(d.en_ligne) === JSON.stringify(d.brouillon);
      sortie.replaceChildren(voir(d.en_ligne), ...(pareil ? [] : [h("p", { class: "note" }, "Après publication :"), voir(d.brouillon)]));
    } catch (x) { sortie.replaceChildren(h("p", { class: "note erreur" }, x.message)); }
  }, 350); };
  const f = h("div", { class: "bloc essai", oninput: lire }, champ("Exploitant", e), champ("Mode", m), champ("Course", c), champ("Arrêt", k));
  return [f, sortie];
}

function regler(r = {}, existe = false) {
  let genre = r.genre ?? "arret", ligne = r.genre === "ligne" ? r.ligne ?? null : null, lieu = r.lat != null ? { nom: r.nom, lat: r.lat, lon: r.lon } : null, t, tours = 0, noms = [];
  const avant = existe ? r.cle : null, corps = h("div", {}), avis = h("p", { class: "second", role: "status" });
  const enregistrer = h("button", { class: "bouton", type: "submit", disabled: true }, "Enregistrer");
  const ex = nombre(r.exploitant), nomEx = h("em", {}), mode = liste(MODES.map(x => [x, x]), r.mode ?? "Bus urbain"), course = nombre(r.course), code = nombre(r.code);
  const nom = h("input", { value: r.genre === "ligne" ? "" : r.nom ?? "", autocomplete: "off", list: "noms" }), propositions = h("datalist", { id: "noms" });
  const foi = liste(FOIS, r.foi ?? "validation observée"), raison = h("input", { value: r.raison ?? "", placeholder: "facultatif", autocomplete: "off" });
  const cherche = h("input", { placeholder: "Numéro de ligne", "aria-label": "Chercher une ligne", autocomplete: "off" }), trouvees = h("div", { class: "trouvees" });
  const choisir = id => { ligne = id; r.parmi = null; cherche.value = ""; proposer(); verifier(); };
  const proposer = () => {
    const q = plat(cherche.value.trim());
    // Le nom exact d'abord, puis le même mode que la carte.
    const loin = x => (plat(x.nom) === q ? 0 : 2) + (famille(x.mode) === famille(mode.value) ? 0 : 1);
    const l = q ? [...lignes.values()].filter(x => plat(x.nom).startsWith(q)).sort((a, b) => loin(a) - loin(b)).slice(0, 8).map(x => x.id) : r.parmi ?? (ligne ? [ligne] : []);
    trouvees.replaceChildren(...l.map(id => {
      const reseau = [...new Set(lignes.get(id)?.courses.map(k => exploitants[k[0]]).filter(Boolean))].at(-1) ?? lignes.get(id)?.mode;
      return h("button", { type: "button", "aria-pressed": String(id === ligne), onclick: () => choisir(id) }, indice(id), h("span", { class: "second" }, reseau));
    }));
  };
  const lire = () => genre === "exploitant" ? { genre, exploitant: entier(ex), nom: nom.value }
    : { genre, exploitant: entier(ex), mode: mode.value, course: entier(course), foi: foi.value, raison: raison.value,
        ...(genre === "ligne" ? { ligne } : { code: entier(code), nom: nom.value, lat: lieu?.nom === nom.value ? lieu.lat : null, lon: lieu?.nom === nom.value ? lieu.lon : null }) };
  const complet = x => x.exploitant != null && (genre === "exploitant" ? x.nom.trim() : genre === "ligne" ? x.course != null && x.ligne : x.code != null && x.nom.trim());
  function verifier() {
    nomEx.textContent = ex.value ? exploitants[ex.value] ?? "Inconnu" : "";
    clearTimeout(t); const moi = ++tours; enregistrer.disabled = true; avis.className = "second"; avis.textContent = "";
    if (!complet(lire())) return;
    t = setTimeout(async () => {
      try { const { note } = await api("regle", { regle: lire(), avant, essai: true }); if (moi === tours) { avis.textContent = note ?? ""; enregistrer.disabled = false; } }
      catch (e) { if (moi === tours) { avis.className = "erreur"; avis.textContent = e.message; } }
    }, 350);
  }
  // Les arrêts de la ligne annoncée se proposent d'eux-mêmes, avec leur position.
  let vues = null;
  async function suggerer() {
    if (genre !== "arret") return;
    const ids = [...lignes.values()].filter(l => l.courses.some(([e, c, m]) => String(e) === ex.value && String(c) === course.value && m === mode.value)).map(l => l.id);
    const id = ids.length === 1 ? ids[0] : r.genre === "arret" ? r.ligne : null;
    if (id === vues) return; vues = id;
    try { noms = id ? (await api("ligne/" + encodeURIComponent(id))).arrets : []; } catch { noms = []; }
    propositions.replaceChildren(...noms.map(a => h("option", { value: a.nom }))); placer();
  }
  const placer = () => { const a = noms.find(x => x.nom === nom.value); if (a) { lieu = { nom: a.nom, lat: a.lat, lon: a.lon }; verifier(); } };
  function dessiner() {
    corps.replaceChildren(...[
      !existe && h("div", { class: "bloc" }, choix([["arret", "Arrêt"], ["ligne", "Ligne"], ["exploitant", "Exploitant"]], genre, v => { genre = v; dessiner(); })),
      bandeau("Quand la carte dit"),
      h("div", { class: "bloc" }, champ("Exploitant", ex, nomEx), genre !== "exploitant" && champ("Mode", mode), genre !== "exploitant" && champ("Course", course), genre === "arret" && champ("Code d'arrêt", code)),
      bandeau("Afficher"),
      h("div", { class: "bloc" }, genre === "ligne" ? [champ("Ligne", cherche), trouvees] : [champ("Nom", nom), propositions]),
      genre !== "exploitant" && [bandeau("Preuve"), h("div", { class: "bloc" }, champ("Source", foi), champ("Note", raison))],
    ].flat(3).filter(Boolean));
    proposer(); verifier(); suggerer();
  }
  feuille(existe ? "Modifier la règle" : "Nouvelle règle", h("form", { oninput: ev => { if (ev.target === cherche) proposer(); if (ev.target === nom) placer(); if ([ex, course, mode].includes(ev.target)) suggerer(); verifier(); }, onsubmit: ev => {
    ev.preventDefault(); agir(async () => { await api("regle", { regle: lire(), avant }); fermer(); dire("Règle enregistrée, à publier"); conflits = null; montrer("regles"); api("conflits").then(c => { conflits = c; barre(); }).catch(() => {}); })();
  } }, corps, h("div", { class: "bloc" }, avis, enregistrer)),
  existe && confirmer({ class: "lien danger note" }, "Retirer cette règle", "Confirmer le retrait", async () => { await api("regle/retirer", { cle: r.cle }); fermer(); dire("Règle retirée"); montrer("regles"); }));
  dessiner();
}

// ── Accès

async function acces() {
  const d = await api("acces"), nom = h("input", { placeholder: "Prénom", "aria-label": "Prénom", autocomplete: "off" });
  feuille(d.qui,
    bandeau("Passkeys", d.passkeys.length),
    d.passkeys.map(p => h("div", { class: "rang" }, h("span", { class: "texte" }, p.nom, h("span", { class: "second" }, `Depuis le ${jour(p.cree)}`)),
      d.passkeys.length > 1 && confirmer({ class: "lien danger" }, "Retirer", "Confirmer", async () => { await api("passkey/oublier", { id: p.id }); dire("Passkey retirée"); acces(); }))),
    h("div", { class: "bloc" }, h("button", { class: "bouton second-choix", onclick: agir(async () => { await creerPasskey(await api("passkey", {}), {}); dire("Passkey ajoutée"); acces(); }) }, "Ajouter cet appareil")),
    bandeau("Donner un accès"),
    h("form", { class: "bloc saisie", onsubmit: ev => { ev.preventDefault(); agir(async () => {
      const i = await api("inviter", { nom: nom.value });
      feuille(`Clé pour ${i.nom}`, h("div", { class: "bloc" }, h("p", { class: "code" }, i.cle), h("p", {}, `Envoie-la à ${i.nom} avec l'adresse de cette page. Elle sert une seule fois, pendant 15 minutes, et ne se réaffichera pas.`),
        h("button", { class: "bouton", onclick: agir(async () => { await navigator.clipboard.writeText(`${location.origin}/admin\n${i.cle}`); dire("Copié"); }) }, "Copier l'adresse et la clé")));
    })(); } }, nom, h("button", { class: "bouton" }, "Créer une clé")),
    d.journal.length > 0 && [bandeau("Journal"), d.journal.map(j => h("div", { class: "rang" }, h("span", { class: "texte" }, h("span", { class: "journal" }, j.texte.replace(/^[^\p{L}\p{N}«]+/u, "")), h("span", { class: "second" }, `${j.qui}, ${new Date(j.date).toLocaleString("fr-FR", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" })}`))))],
    h("div", { class: "bloc" }, h("button", { class: "bouton second-choix", onclick: agir(async () => { const d = await api("export"); const a = h("a", { href: URL.createObjectURL(new Blob([JSON.stringify(d, null, 2)], { type: "application/json" })), download: "regles.json" }); a.click(); }) }, "Exporter les règles en ligne"),
      h("button", { class: "bouton second-choix", onclick: agir(async () => { await api("sortir", {}); ouvert = false; fermer(); entrer(false); }) }, "Se déconnecter")));
}

// ── Feuille

const fermer = () => $("#feuille").close();
function feuille(titre, ...corps) {
  const f = $("#feuille");
  f.replaceChildren(h("div", { class: "entete" }, h("h1", {}, titre), h("button", { class: "lien", onclick: fermer }, "Fermer")), h("div", { class: "corps" }, corps));
  if (!f.open) f.showModal();
  f.scrollTop = 0;
}
$("#feuille").addEventListener("click", ev => { if (ev.target === ev.currentTarget) fermer(); });

const PAGES = { avancement, conflits: pageConflits, arrets, regles: () => pageRegles() };
entrer();
