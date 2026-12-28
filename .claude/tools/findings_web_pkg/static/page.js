(() => {
const all = selector => [...document.querySelectorAll(selector)];
const loaded = field => [...field.options].filter(option => option.defaultSelected).pop() || [...field.options].filter(option => !option.disabled)[0];
const dirty = form => form.hasAttribute("data-sin-guardar") || [...form.elements].some(field =>
  field.type === "file" ? field.files.length > 0
  : field.type === "select-one" ? Boolean(loaded(field)) && !loaded(field).selected
  : field.type === "select-multiple" ? [...field.options].some(option => option.selected !== option.defaultSelected)
  : field.type === "checkbox" || field.type === "radio" ? field.checked !== field.defaultChecked
  : field.defaultValue !== undefined && field.value !== field.defaultValue);
const clock = seconds => Math.floor(seconds / 60) + ":" + String(seconds % 60).padStart(2, "0");

let sending = null;
const sent = new Set();
let release = () => {};
const unlock = () => { sent.clear(); sending = null; release(); release = () => {}; };

const wait = form => setTimeout(() => {
  if (sending !== form) return;
  const limit = Number(form.dataset.tope);
  const fields = [...form.elements];
  for (const field of fields) field.disabled = true;
  const note = form.querySelector(".hint");
  const idle = note.textContent;
  note.setAttribute("role", "status");
  const stop = document.createElement("button");
  stop.className = "secondary";
  stop.type = "button";
  stop.textContent = "Detener";
  form.append(stop);
  const started = Date.now();
  const tick = () => { note.textContent = "Consultando al Provider… " + clock(Math.min(limit, Math.floor((Date.now() - started) / 1000))) + " / " + clock(limit); };
  tick();
  const timer = setInterval(tick, 1000);
  release = () => { clearInterval(timer); note.textContent = idle; note.removeAttribute("role"); stop.remove(); for (const field of fields) field.disabled = false; };
  stop.addEventListener("click", () => { window.stop(); unlock(); });
}, 0);

document.addEventListener("submit", event => {
  const form = event.target;
  if (form.hasAttribute("data-pdf-descarga")) {
    const draft = document.getElementById("borrador");
    if (held && draft && dirty(draft)) { event.preventDefault(); lock(true); held.removeAttribute("hidden"); }
    return;
  }
  if (sent.has(form)) { event.preventDefault(); return; }
  sent.add(form);
  sending = form;
  if (form.hasAttribute("data-espera")) wait(form);
});
document.addEventListener("keydown", event => { if (event.key === "Escape") unlock(); });
const save = document.querySelector("button[aria-keyshortcuts]");
document.addEventListener("keydown", event => {
  if (!save || (event.key !== "s" && event.key !== "S") || !(event.ctrlKey || event.metaKey) || event.shiftKey || event.altKey) return;
  event.preventDefault();
  if (!save.disabled) save.form.requestSubmit(save);  // requestSubmit does not check disabled (64-7)
});
addEventListener("beforeunload", event => {
  if (all("form[data-guard]").some(form => form !== sending && dirty(form))) { event.preventDefault(); event.returnValue = ""; unlock(); }  // «Quedarse» cancels the send: never leave it locked
});

const fileInput = node => (node.closest("form") || document.querySelector("form.gal-up"))?.querySelector("input[type=file][data-max-archivos]");
const boxes = new Map();
const draw = (input, alerts) => {
  boxes.get(input)?.remove();
  const box = document.createElement("div");
  for (const text of alerts) {
    const alert = document.createElement("p");
    alert.className = "notice";
    alert.setAttribute("role", "alert");
    alert.textContent = text;
    box.append(alert);
  }
  for (const file of input.files) {
    const row = document.createElement("div");
    row.className = "adj-op";
    const picture = document.createElement("img");
    picture.alt = file.name;
    const reader = new FileReader();
    reader.addEventListener("load", () => { picture.src = reader.result; });
    reader.readAsDataURL(file);
    const label = document.createElement("span");
    label.textContent = file.name + " · " + Math.round(file.size / 102.4) / 10 + " KiB";
    const remove = document.createElement("button");
    remove.type = "button";
    remove.textContent = "quitar";
    remove.addEventListener("click", () => take(input, [...input.files].filter(kept => kept !== file), []));
    row.append(picture, label, remove);
    box.append(row);
  }
  if (box.childElementCount) { input.after(box); boxes.set(input, box); } else boxes.delete(input);
  const holder = input.closest("details");
  if (holder && input.files.length) holder.open = true;
};
const take = (input, kept, incoming) => {
  const most = Number(input.dataset.maxArchivos);
  const bytes = Number(input.dataset.maxBytes);
  const files = [...kept];
  const alerts = [];
  for (const file of incoming) {
    if (!/^image\/(png|jpeg)$/.test(file.type)) alerts.push("«" + file.name + "» no es PNG ni JPEG");
    else if (file.size > bytes) alerts.push("«" + file.name + "» pesa más de " + bytes / 1048576 + " MiB");
    else if (files.length >= most) alerts.push("«" + file.name + "» no entra: máximo " + most + " archivos por envío");
    else files.push(file);
  }
  const transfer = new DataTransfer();
  for (const file of files) transfer.items.add(file);
  input.files = transfer.files;
  draw(input, alerts);
};
document.addEventListener("change", event => { if (event.target.matches("input[type=file][data-max-archivos]")) take(event.target, [], [...event.target.files]); });
document.addEventListener("paste", event => {
  const images = [...event.clipboardData.files].filter(file => file.type.startsWith("image/"));
  const input = images.length && fileInput(event.target);
  if (!input) return;
  event.preventDefault();
  take(input, input.files, images);
});
const carriesFiles = event => [...event.dataTransfer.types].includes("Files");
document.addEventListener("dragover", event => { if (carriesFiles(event)) event.preventDefault(); });
document.addEventListener("drop", event => {
  if (!carriesFiles(event)) return;
  event.preventDefault();
  const input = event.target.closest("form")?.querySelector("input[type=file][data-max-archivos]");
  if (input) take(input, input.files, [...event.dataTransfer.files]);
});

const needed = { confirmed: "corroboracion", needs_validation: "bloqueo", remediated: "retest" };
const demand = radio => { for (const area of radio.form.querySelectorAll("textarea[data-requerido]")) area.required = needed[radio.value] === area.name; };
document.addEventListener("change", event => { if (event.target.name === "estado") demand(event.target); });
for (const radio of all('input[name="estado"]:checked')) demand(radio);

const held = document.querySelector("[data-retenida]");
const lock = on => { for (const link of all("a[data-descarga], form[data-pdf-descarga] button")) { if (on) link.setAttribute("aria-disabled", "true"); else link.removeAttribute("aria-disabled"); } };
document.addEventListener("click", event => {
  const draft = document.getElementById("borrador");
  if (!held || !event.target.closest("a[data-descarga]") || !draft || !dirty(draft)) return;
  event.preventDefault();
  lock(true);
  held.removeAttribute("hidden");
});
document.addEventListener("keydown", event => { if (held && event.key === "Escape") held.setAttribute("hidden", ""); });

const stamp = document.querySelector("time[data-guardado]");
const saidAt = stamp ? Date.parse(stamp.getAttribute("datetime")) : NaN;
const ago = () => {
  const minutes = Math.floor((Date.now() - saidAt) / 60000);
  stamp.textContent = minutes < 1 ? "hace instantes" : minutes < 60 ? "hace " + minutes + " min" : minutes < 1440 ? "hace " + Math.floor(minutes / 60) + " h" : "hace " + Math.floor(minutes / 1440) + " d";
};
if (saidAt > 0) { ago(); setInterval(ago, 60000); }

let moving = null, start = -1;
for (const row of all("[data-fila]")) {
  const grip = document.createElement("span");
  grip.className = "asa";
  grip.textContent = "⠿";
  grip.setAttribute("draggable", "true");
  grip.setAttribute("aria-hidden", "true");
  row.prepend(grip);
}
document.addEventListener("dragstart", event => {
  if (event.target.className !== "asa") return;
  moving = event.target.parentNode;
  start = [...moving.parentNode.children].indexOf(moving);
  event.dataTransfer.setData("text/plain", "");  // Firefox starts no drag without data
});
document.addEventListener("dragover", event => {
  const over = moving && event.target instanceof Element && event.target.closest("[data-fila]");
  if (!over || over.parentNode !== moving.parentNode) return;
  event.preventDefault();
  const box = over.getBoundingClientRect();
  if (over !== moving) { if (event.clientY < box.top + box.height / 2) over.before(moving); else over.after(moving); }
});
document.addEventListener("drop", event => {
  if (!moving) return;
  event.preventDefault();
  const row = moving;
  moving = null;  // sent here, not on dragend: a browser may skip dragend once the source node moved
  const send = [...row.parentNode.children].indexOf(row) !== start && row.querySelector("[data-soltar]");
  if (send) send.form.requestSubmit(send);
});
document.addEventListener("dragend", () => {
  if (!moving) return;
  const row = moving, list = row.parentNode;
  moving = null;
  const place = [...list.children].filter(child => child !== row)[start];
  if (place) place.before(row); else list.append(row);
});

const pane = document.getElementById("vista-previa");
const tools = document.querySelector("[data-vista-js][hidden]");
if (pane && tools) {
  tools.removeAttribute("hidden");
  const paper = pane.querySelector(".paper");
  const sheet = paper && paper.querySelector(".sheet");
  const shown = tools.querySelector('[data-zoom="0"]');
  const levels = [50, 75, 90, 100, 110, 125, 150];
  let label = "Ancho";
  if (sheet && shown) for (const button of tools.querySelectorAll("[data-zoom]")) button.addEventListener("click", () => {
    const step = +button.getAttribute("data-zoom");
    const now = Math.round(sheet.getBoundingClientRect().width / (sheet.matches(".p-carta") ? 816 : 793.7) * 100);  // 210 mm or 8.5 in at 96 px per inch
    const next = step < 0 ? levels.filter(n => n < now - 2).pop() || levels[0] : levels.filter(n => n > now + 2)[0] || levels[levels.length - 1];
    label = step ? next + "%" : label === "Ancho" ? "Página" : "Ancho";
    paper.removeAttribute("data-escala");
    paper.removeAttribute("data-modo");
    if (step) paper.setAttribute("data-escala", next);
    else if (label === "Página") paper.setAttribute("data-modo", "pagina");
    shown.textContent = label;
  });
  tools.querySelector("[data-completa]").addEventListener("click", () => { if (document.fullscreenElement) document.exitFullscreen(); else pane.requestFullscreen(); });
}

const draft = document.getElementById("borrador");
const said = document.querySelector(".top .estado");
const chips = [said, document.querySelector("[data-estado-sucio]"), document.querySelector("[data-estado-guardando]")];
const state = on => { for (const chip of chips) { if (chip === on) chip.removeAttribute("hidden"); else chip.setAttribute("hidden", ""); } };
if (draft && chips.every(Boolean)) {
  document.addEventListener("submit", event => { if (!event.defaultPrevented && event.target === draft && event.submitter && event.submitter.value === "guardar") state(chips[2]); });
  addEventListener("beforeunload", event => { if (event.defaultPrevented) state(dirty(draft) ? chips[1] : said); });  // «Quedarse» cancels the save: the saving chip never stays
}

// spec 062b T7 (REQ-RPT-071): the three `input` bodies (blocked downloads, the row chip, the top chip) live in `edited(area)`, called by the one `input` listener and by the format bar below.
const edited = area => {
  if (area.type === "text" && area.getAttribute("name") === "vector" && area.closest(".cvss-entry")) {
    if (area.value === area.defaultValue) area.removeAttribute("data-vector-editado");
    else area.setAttribute("data-vector-editado", "");
  }
  if (held && area.form === draft) { lock(dirty(draft)); if (!dirty(draft)) held.setAttribute("hidden", ""); }  // a dirty draft shows its downloads disabled before any click (spec 029 D5)
  const row = area.form === draft && area.closest("[data-fila]");  // only #borrador fields move the row chip: the bar's select has no form (REQ-RPT-103)
  const spare = row && row.querySelector("[data-ficha-viva]");  // a row the server drew «En edición» has no spare chip: it stays as drawn
  if (spare) {
    const changed = area.value !== area.defaultValue;
    for (const [chip, on] of [[spare, changed], [row.querySelector("[data-ficha]"), !changed]]) { if (on) chip.removeAttribute("hidden"); else chip.setAttribute("hidden", ""); }
  }
  if (draft && chips.every(chip => chip) && !draft.hasAttribute("data-sin-guardar") && area.form === draft) state(dirty(draft) ? chips[1] : said);
};
document.addEventListener("input", event => { edited(event.target); });

// spec 062b T7 (REQ-RPT-103): the format bar. The handler writes only what the button's data-antes/data-despues and that bar's select value say — module constants drawn by the server, never draft text — and only into the textarea of the same [data-fila] whose form is #borrador.
for (const bar of all("[data-md-bar]")) bar.removeAttribute("hidden");  // without JS the bar stays `hidden` (REQ-RPT-103)
document.addEventListener("click", event => {
  const button = event.target.closest("[data-md-bar] button");
  if (!button) return;
  const before = button.getAttribute("data-antes"), after = button.getAttribute("data-despues");
  if (typeof before !== "string" || typeof after !== "string") return;  // only bar buttons carry those two (the server's); any other click leaves without touching anything
  const bar = button.closest("[data-md-bar]");
  const row = bar.closest("[data-fila]");
  const area = row && row.querySelector("textarea");
  if (!area || area.form !== draft) return;
  const from = area.selectionStart, to = area.selectionEnd, middle = area.value.slice(from, to);  // reading the selection: the only one that does (the «Código» fence case)
  if (button.hasAttribute("data-usa-select")) {
    const pick = bar.querySelector("select");
    if (!pick || !pick.value) return;
    area.setRangeText(before + pick.value + after, to, to, "end");  // «Captura» inserts the whole citation after the selection and keeps it (setRangeText is outside the undo history, so replacing would lose the text)
  } else if (middle.includes("\n") && before === "`") {
    const fence = before + before + before;
    area.setRangeText("\n" + fence + "\n" + middle + "\n" + fence + "\n", from, to, "end");  // «Código» over a multi-line selection uses a fence
  } else {
    area.setRangeText(after, to, to, "end");   // wrap the selection: first the close, then the open, like plan §3.5
    area.setRangeText(before, from, from, "end");
  }
  area.focus();
  edited(area);  // an insertion counts as unsaved exactly like typing, without `new Event`
});

const bindSplit = (panel, divider, opener, memo, sign, minPanel, minOther, keepOpen) => {
  const box = sign > 0 ? panel.parentNode : panel;
  const grid = box.parentNode;
  const summary = sign > 0 ? "#editor > summary" : "#asistente > summary";
  let chosen = 0, from = null, base = 0;
  const keep = (folded, p) => {
    try { sessionStorage.setItem(memo, JSON.stringify({ w: chosen, c: folded ? 1 : 0, p })); } catch { /* storage blocked: keep server defaults */ }
  };
  const mark = width => {
    const room = grid.clientWidth;
    divider.setAttribute("aria-valuemin", Math.round(minPanel / room * 100));
    divider.setAttribute("aria-valuemax", Math.round((room - minOther - divider.offsetWidth) / room * 100));
    divider.setAttribute("aria-valuenow", Math.round(width / room * 100));
  };
  const size = wanted => {
    const most = grid.clientWidth - minOther - divider.offsetWidth;
    chosen = Math.round(Math.min(most, wanted < minPanel ? minPanel : wanted));
    box.style.width = chosen + "px";
    mark(chosen);
  };
  divider.removeAttribute("hidden");
  if (opener) opener.removeAttribute("hidden");
  let saved = null;
  try { saved = JSON.parse(sessionStorage.getItem(memo)); } catch { /* storage blocked or not JSON: the defaults */ }
  if (saved && Number.isInteger(saved.w) && saved.w > 0) chosen = saved.w;
  if (chosen && divider.offsetWidth) size(chosen); else mark(box.getBoundingClientRect().width);
  if (saved && saved.c === 1 && (sign > 0 || divider.offsetWidth) && !keepOpen()) panel.open = false;
  divider.addEventListener("pointerdown", event => {
    if (event.button !== 0) return;
    event.preventDefault();
    from = event.clientX;
    base = box.getBoundingClientRect().width;
  });
  document.addEventListener("pointermove", event => {
    if (from === null) return;
    if (!event.buttons) { from = null; keep(false); return; }  // the release happened where no pointerup reached the page
    size(base + sign * (event.clientX - from));
  });
  document.addEventListener("pointerup", () => { if (from !== null) { from = null; keep(false); } });
  divider.addEventListener("keydown", event => {
    const now = box.getBoundingClientRect().width;
    const to = event.key === "ArrowLeft" ? now - sign * 16 : event.key === "ArrowRight" ? now + sign * 16 : event.key === "Home" ? minPanel : event.key === "End" ? grid.clientWidth : null;
    if (to === null) return;
    event.preventDefault();
    size(to);
    keep(false);
  });
  document.addEventListener("click", event => {
    if (event.target.closest(summary)) { if (sign > 0 || divider.offsetWidth) keep(panel.open); }  // the toggle comes after the click: open now means folded next
    else if (opener && event.target.closest("[data-editor-abrir]")) { panel.open = true; keep(false); panel.querySelector("summary").focus(); }
    else if (sign < 0 && event.target.closest('a[href="#asistente"]')?.getAttribute("href") === "#asistente") {
      panel.open = true;
      if (divider.offsetWidth) { event.preventDefault(); keep(false); }
      const question = panel.querySelector(".composer textarea");
      if (question) question.focus({ preventScroll: true });
    }
  });
  return { keep, saved };
};

const editor = document.getElementById("editor");
const divider = document.querySelector("[data-divisor]");
const opener = document.querySelector("[data-editor-abrir]");
let rememberPreview = () => {};
if (editor && divider && opener) {
  const { keep, saved } = bindSplit(editor, divider, opener, "editor:", 1, 320, 400,
    () => document.querySelector(".editor-body > [role=alert], #identidad-p[open]") || location.hash.startsWith("#fila-"));
  // P-10 and a frame mismatch reload the whole page. Carry only the panel layout across that one navigation.
  const layout = saved?.p;
  if (layout) keep(saved.c === 1);
  if (draft) {
    const box = document.querySelector(".editor-body");
    const panels = () => all(".editor-body details");
    rememberPreview = () => keep(!editor.open, { open: panels().map(panel => panel.open ? 1 : 0), y: Math.round(box.scrollTop) });
    const current = layout && panels();
    if (layout && location.hash === "#vista-previa" && draft.hasAttribute("data-sin-guardar")
        && !document.querySelector(".editor-body [role=alert]:not([hidden])")
        && Number.isInteger(layout.y) && layout.y >= 0 && Array.isArray(layout.open)
        && layout.open.length === current.length && layout.open.every(n => n === 0 || n === 1)) {
      for (let i = 0; i < current.length; i++) current[i].open = layout.open[i] === 1;
      box.scrollTop = layout.y;
    }
  }
}

const asistente = document.getElementById("asistente");
const asistDivider = document.querySelector("[data-asist-divisor]");
if (asistente && asistDivider) {
  bindSplit(asistente, asistDivider, null, "asistente:", -1, 280, 420,
    () => asistente.querySelector("[role=alert]") || location.hash === "#asistente");
}

addEventListener("load", () => {
  const log = document.querySelector(".chat-log");
  const mine = all(".chat-log .msg-user").pop();
  if (mine) log.scrollTop += mine.getBoundingClientRect().top - log.getBoundingClientRect().top;
  if (location.hash === "#asistente") {
    const question = document.querySelector(".composer textarea");
    if (question) question.focus({ preventScroll: true });
  }
});

const here = location.pathname.match(/^\/w\/([A-Za-z0-9][A-Za-z0-9._-]{0,30})\/(?:f\/([1-9][0-9]{0,9}))?/);
if (here) {
  const key = "lista:" + here[1];
  const lines = all("a.finding-title").map(link => Number(link.getAttribute("href").split("/").pop()));
  if (lines.length) {
    try { sessionStorage.setItem(key, JSON.stringify({ q: location.search, f: lines })); } catch { /* storage blocked: the triage links are optional */ }
  } else if (here[2]) {
    let photo = null;
    try { photo = JSON.parse(sessionStorage.getItem(key)); } catch { /* storage blocked or not JSON: no triage links */ }
    if (photo && /^(\?[A-Za-z0-9_.~%+=&-]*)?$/.test(photo.q) && Array.isArray(photo.f) && photo.f.every(line => Number.isInteger(line) && line > 0)) {
      const back = document.querySelector(".detail>a.back-link");
      if (back) back.href = "/w/" + here[1] + "/" + photo.q;
      const at = photo.f.indexOf(Number(here[2]));
      const actions = document.querySelector(".detail-actions");
      if (at >= 0 && actions) {
        const step = (label, line) => {
          const link = document.createElement(line ? "a" : "span");  // both always drawn, so k/N never moves
          link.className = "button button-secondary";
          if (line) link.href = "/w/" + here[1] + "/f/" + line; else link.setAttribute("aria-disabled", "true");
          link.textContent = label;
          return link;
        };
        const count = document.createElement("span");
        count.className = "mono";
        count.textContent = at + 1 + "/" + photo.f.length;
        actions.prepend(step("‹ Anterior", photo.f[at - 1]), count, step("Siguiente ›", photo.f[at + 1]));
      }
    }
  }
}
const tabs = ["#resumen", "#evidencia", "#registro", "#comentarios"];  // the open tab survives Editar, Cancelar and Guardar: the server never sees the #fragment, so it is read when the link or the form is used
const withTab = url => url.split("#")[0] + (tabs.includes(location.hash) ? location.hash : "");
document.addEventListener("click", event => {
  const link = event.target.closest("a[data-pestana]");
  if (link) link.setAttribute("href", withTab(link.getAttribute("href")));
});
document.addEventListener("submit", event => {
  const form = event.target;
  if (form.matches("form[data-pestana]")) form.setAttribute("action", withTab(form.getAttribute("action")));
});

const fragmentElements = @@ELEMENTOS@@, fragmentAttributes = @@ATRIBUTOS@@, fragmentImages = @@IMG@@;
const sizes = @@TAMANOS@@, sizeName = /^(?:@@SIZE@@)$/;
const send = async (url, body) => {
  try { return await fetch(url, { method: "POST", mode: "same-origin", credentials: "same-origin", cache: "no-store", redirect: "error", signal: AbortSignal.timeout(20000), body }); }
  catch { return null; }
};
const previewEditor = document.querySelector("form#borrador");
const trigger = document.querySelector("button[data-fragmento]");
const capture = document.getElementById("captura");
const preview = pane && pane.querySelector("div.preview");
const scroller = pane && (pane.querySelector(".paper") || (preview && preview.parentNode));
let sheet = preview;
const updating = document.querySelector("[data-estado-actualizando]");
const stateChip = document.querySelector(".top .estado");
const dirtyChip = document.querySelector("[data-estado-sucio]");
const hashes = document.querySelector("[data-hashes-borrador]");
const vpNotes = ["fallo", "viejo", "pausa"].map(name => document.querySelector(`[data-aviso-vp="${name}"]`)).filter(Boolean);
const vpNote = name => document.querySelector(`[data-aviso-vp="${name}"]`);
const showVp = name => { for (const note of vpNotes) note.setAttribute("hidden", ""); vpNote(name)?.removeAttribute("hidden"); };
const hideVp = () => { for (const note of vpNotes) note.setAttribute("hidden", ""); };
const fits = node => fragmentElements.includes(node.localName) && [...node.attributes].every(attr => fragmentAttributes.includes(attr.name))
  && (node.localName !== "input" || (node.getAttribute("type") === "radio" && node.getAttribute("form") === "borrador" && sizeName.test(node.getAttribute("name") || "") && sizes.includes(node.getAttribute("value")) && Boolean(node.closest(".tam"))))
  && (node.localName !== "img" || fragmentImages.some(prefix => (node.getAttribute("src") || "").startsWith(prefix)));
const sheetOf = body => {
  const doc = new DOMParser().parseFromString(body, "text/html");
  const root = doc.body.firstElementChild;
  if (doc.head.childNodes.length || doc.body.childNodes.length !== 1 || !root || !root.matches("div.preview")) return null;
  return [root, ...root.querySelectorAll("*")].every(fits) ? root : null;
};
let last = null, running = false, again = false, native = false, pauseTimer = null, uploading = false, priorChip = null;
const showState = on => {
  if (on) {
    priorChip = stateChip && !stateChip.hasAttribute("hidden") ? stateChip : dirtyChip && !dirtyChip.hasAttribute("hidden") ? dirtyChip : stateChip;
    priorChip?.setAttribute("hidden", "");
    updating?.removeAttribute("hidden");
  } else {
    updating?.setAttribute("hidden", "");
    priorChip?.removeAttribute("hidden");
    priorChip = null;
  }
};
const requestNative = () => { native = true; previewEditor.requestSubmit(trigger); native = false; };
const refresh = async click => {
  if (!previewEditor || !trigger || !preview || !sheet) return;
  const body = new URLSearchParams(new FormData(previewEditor, trigger));
  if (!click && String(body) === last) return;
  if (running) { again = true; return; }
  running = true;
  showState(true);
  try {
    const response = await send(trigger.getAttribute("data-fragmento"), body);
    if (response && response.status === 200 && response.headers.get("Content-Type") === "text/html; charset=utf-8") {
      const fresh = sheetOf(await response.text());
      if (fresh) {
        const scrollTop = scroller ? scroller.scrollTop : 0;
        sheet.replaceWith(fresh);
        if (scroller) scroller.scrollTop = scrollTop;
        sheet = fresh;
        last = String(body);
        previewEditor.setAttribute("data-sin-guardar", "");
        stateChip?.setAttribute("hidden", "");
        dirtyChip?.removeAttribute("hidden");
        hashes?.removeAttribute("hidden");
        lock(true);
        priorChip = dirtyChip;
        hideVp();
      } else showVp("fallo");
    } else if (click && response && (response.status === 409 || response.status === 422)) {
      requestNative();
    } else if (!click && response && response.status === 409) showVp("viejo");
    else if (!click && response && response.status === 422) { /* the native pause stays quiet */ }
    else showVp("fallo");
  } catch { showVp("fallo"); }
  finally {
    running = false;
    showState(false);
    if (again) { again = false; refresh(false); }
  }
};
if (previewEditor && trigger) {
  document.addEventListener("submit", event => {
    if (event.defaultPrevented || event.submitter !== trigger) return;
    if (native || !sheet || String(new URLSearchParams(new FormData(previewEditor, trigger))) === last) {
      rememberPreview();
      return;
    }
    event.preventDefault();
    sent.delete(previewEditor);
    if (sending === previewEditor) sending = null;
    refresh(true);
  });
  document.addEventListener("input", event => {
    const area = event.target;
    if (!sheet || area.form !== previewEditor || area.closest("#vista-previa")) return;
    if (area.type === "radio" && area.closest(".tam")) return;
    if (!sheet.hasAttribute("data-pausa")) { showVp("pausa"); return; }
    clearTimeout(pauseTimer);
    pauseTimer = setTimeout(() => refresh(false), 1500);
  });
}

const captureNotes = capture && document.querySelector("[data-captura-avisos]");
const captureNote = name => captureNotes && captureNotes.querySelector(`[data-captura="${name}"]`);
const showCapture = name => {
  if (!captureNotes) return;
  for (const note of captureNotes.querySelectorAll("[data-captura]")) note.setAttribute("hidden", "");
  captureNote(name)?.removeAttribute("hidden");
};
const captureArea = target => {
  const area = target.closest("textarea");
  const row = area && area.closest("[data-fila]");
  const bar = row && row.querySelector("[data-md-bar]");
  return capture && area && area.form === draft && row && bar ? [area, bar] : null;
};
const uploadCapture = async (area, bar, file, position, value) => {
  uploading = true;
  captureNotes && bar.after(captureNotes);
  showCapture("subiendo");
  try {
    const body = new FormData(capture);
    body.append("archivo", file);
    const response = await send(capture.getAttribute("action"), body);
    if (response && response.status === 200) {
      const sha = await response.text();
      if (/^[0-9a-f]{64}$/.test(sha)) {
        const at = area.value === value ? position : area.value.length;
        area.setRangeText(capture.getAttribute("data-antes") + sha + capture.getAttribute("data-despues"), at, at, "end");
        edited(area);
        for (const pick of all("[data-md-bar] .md-cap select")) {
          if ([...pick.options].some(option => option.getAttribute("value") === sha)) continue;
          const option = document.createElement("option");
          option.setAttribute("value", sha);
          option.textContent = "Captura " + (pick.options.length + 1);
          pick.append(option);
          pick.parentNode.removeAttribute("hidden");
        }
        showCapture("hecho");
        if (sheet && sheet.hasAttribute("data-pausa")) { clearTimeout(pauseTimer); pauseTimer = setTimeout(() => refresh(false), 1500); }
        return;
      }
    } else if (response && response.status === 422) {
      const message = await response.text();
      for (let n = 1; n <= 4; n++) if (captureNote(`f${n}`)?.textContent === message) { showCapture(`f${n}`); return; }
    }
    showCapture("fallo");
  } catch {
    showCapture("fallo");
  } finally {
    uploading = false;
  }
};
const captureEvent = (event, transfer, paste) => {
  if (paste && [...transfer.types].includes("text/plain")) return;
  const files = [...transfer.files].filter(file => file.type.startsWith("image/"));
  if (!files.length) return;
  if (uploading) { event.preventDefault(); return; }
  const found = captureArea(event.target);
  if (!found) return;
  event.preventDefault();
  const [area, bar] = found;
  captureNotes && bar.after(captureNotes);
  if (files.length !== 1) { showCapture("f3"); return; }
  const file = files[0], max = Number(capture.getAttribute("data-max-bytes"));
  if (!/^image\/(png|jpeg)$/.test(file.type)) { showCapture("f1"); return; }
  if (file.size > max) { showCapture("f2"); return; }
  uploadCapture(area, bar, file, area.selectionEnd, area.value);
};
if (capture) {
  document.addEventListener("paste", event => captureEvent(event, event.clipboardData, true));
  document.addEventListener("drop", event => captureEvent(event, event.dataTransfer, false));
}
})();
